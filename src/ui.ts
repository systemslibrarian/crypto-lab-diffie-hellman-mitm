// ui.ts — Diffie–Hellman & the man in the middle.
//
// One scrollable lesson in five parts, mirroring the prompt's required flow:
//   1. Quick explanation (small numbers)
//   2. Passive eavesdropper — run DH, then actually break it on toy primes
//   3. Active man-in-the-middle (the main event)
//   4. What breaks — unauthenticated vs signed DH, with real ECDSA
//   5. Key takeaways
//
// All interactive controls are keyboard-operable; every status pairs an icon,
// text, and colour. Colour tracks system integrity: a successful MITM is an
// ALARM, never a green "success".

import {
	PRESETS,
	presetById,
	diffieHellman,
	babyStepGiantStep,
	discreteLogCost,
	modPow,
	mitm,
	generateIdentity,
	authenticatedDeliver,
	interceptMessage,
} from './engine.ts';
import type { DhPreset } from './engine.ts';

// ---------- tiny DOM helpers -------------------------------------------------

function el<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string,
	html?: string,
): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (html !== undefined) node.innerHTML = html;
	return node;
}

function escapeHtml(s: string): string {
	return s
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;');
}

// Long values (a 2048-bit modulus is ~617 digits) are truncated for display
// with a copy button that yields the full value.
function copyChip(value: string, label = 'Copy'): string {
	return `<button type="button" class="copy-chip" data-copy="${escapeHtml(value)}" aria-label="Copy ${escapeHtml(label)} to clipboard">📋 ${escapeHtml(label)}</button>`;
}

function shortValue(n: bigint): string {
	const s = n.toString();
	if (s.length <= 28) return `<span class="mono-scroll">${s}</span>`;
	const head = s.slice(0, 12);
	const tail = s.slice(-8);
	return `<span class="mono-scroll" title="${s.length} digits">${head}…${tail}</span> <span class="muted">(${s.length} digits)</span>${copyChip(s, 'value')}`;
}

function wireCopyButtons(root: HTMLElement): void {
	root.addEventListener('click', async (e) => {
		const target = (e.target as HTMLElement | null)?.closest<HTMLButtonElement>('.copy-chip');
		if (!target) return;
		try {
			await navigator.clipboard.writeText(target.dataset.copy ?? '');
			const original = target.innerHTML;
			target.innerHTML = '✓ Copied';
			target.classList.add('copy-chip--ok');
			setTimeout(() => {
				target.innerHTML = original;
				target.classList.remove('copy-chip--ok');
			}, 1400);
		} catch {
			target.innerHTML = '✗ Failed';
		}
	});
}

// A rendered verdict is a statement ABOUT the inputs it was computed from
// ("Recovered Alice's secret: a = 6", "Attack succeeded: Alice's key ≠ Bob's
// key"). The moment those inputs change it is no longer a statement about
// anything on screen, so it must stop presenting itself as the current result.
// We keep the old panel (it is still the last real run) but lead with a notice
// naming the control that recomputes it.
function markStale(panel: HTMLElement, action: string): void {
	if (panel.dataset.stale === 'true') return;
	if (!panel.textContent?.trim()) return;
	panel.dataset.stale = 'true';
	panel.insertAdjacentHTML(
		'afterbegin',
		`<p class="status status--info" data-stale-note>Inputs changed — the result below was computed from the previous values. Press <b>${escapeHtml(action)}</b> to recompute.</p>`,
	);
}

function markFresh(panel: HTMLElement): void {
	delete panel.dataset.stale;
}

function presetOptions(selected: string): string {
	return PRESETS.map(
		(p) => `<option value="${p.id}"${p.id === selected ? ' selected' : ''}>${escapeHtml(p.label)}</option>`,
	).join('');
}

function threatStrip(protects: string[], doesNot: string[]): string {
	const yes = protects.map((t) => `<span class="threat-chip threat-chip--yes">✓ ${escapeHtml(t)}</span>`).join('');
	const no = doesNot.map((t) => `<span class="threat-chip threat-chip--no">✗ ${escapeHtml(t)}</span>`).join('');
	return `<div class="threat-strip" role="note" aria-label="Threat model for this section">${yes}${no}</div>`;
}

function toyBanner(detail: string): string {
	return `<div class="toy-banner" role="note"><span class="toy-banner-tag">Toy params</span><span>${detail}</span></div>`;
}

// Inline SVG horizontal-bar chart of the discrete-log work factor (log2 of the
// ~√p baby-step giant-step cost) for each preset. Pure SVG, no dependency; the
// realistic group's bar runs off the scale of the toy ones, which is the point.
function renderDifficultyChart(): string {
	const data = PRESETS.map((pr) => ({ label: pr.label.split(' — ')[0]!, ...discreteLogCost(pr.p) }));
	const maxWork = Math.max(...data.map((d) => d.approxLog2Steps));
	const W = 680, rowH = 46, barH = 22, x0 = 150, barFull = 470;
	const H = data.length * rowH + 16;
	const workLabel = (n: number): string => (n >= 1000 ? `≈ 2^${Math.round(n)}` : `≈ 2^${n.toFixed(1)}`);
	const rows = data
		.map((d, i) => {
			const y = 12 + i * rowH;
			const len = Math.max(2, (d.approxLog2Steps / maxWork) * barFull);
			const work = workLabel(d.approxLog2Steps);
			return `
				<text class="chart-label" x="${x0 - 12}" y="${y + barH / 2}" text-anchor="end" dominant-baseline="middle">${escapeHtml(d.label)} · ${d.bits}-bit</text>
				<rect class="chart-bar ${d.feasibleHere ? 'chart-bar--toy' : 'chart-bar--real'}" x="${x0}" y="${y}" width="${len.toFixed(1)}" height="${barH}" rx="5"></rect>
				<text class="chart-value" x="${x0 + len + 8}" y="${y + barH / 2}" dominant-baseline="middle">${work} steps</text>`;
		})
		.join('');
	// Describe the chart from the same numbers the bars are drawn from, so the
	// screen-reader text can never disagree with what is rendered.
	const altText =
		'Bar chart of baby-step giant-step cost by modulus size: ' +
		data.map((d) => `${d.bits}-bit, ${workLabel(d.approxLog2Steps).replace('≈ 2^', 'about 2 to the ')} steps`).join('; ') +
		'.';
	return `
		<figure class="chart-figure">
			<figcaption>Baby-step giant-step work by modulus size (bar = log₂ of ≈√p steps)</figcaption>
			<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${escapeHtml(altText)}">
				${rows}
			</svg>
			<p class="muted" style="margin-top:4px">For <em>this</em> algorithm each extra two bits of the modulus roughly double the work (one extra bit multiplies it by about √2; cost ≈ √p), which is why the toy bars are slivers next to the 2048-bit group. Read the bars as the cost of the attack this page actually runs, not as the security of real Diffie–Hellman: against a finite-field group like this one the best known attack is the <b>number field sieve</b>, which is sub-exponential rather than √p. See the caveat under the cost table in Part 2.</p>
		</figure>`;
}

// Clamp a typed exponent into [1, p-2]; fall back if unparseable.
function parseExponent(raw: string, p: bigint, fallback: bigint): bigint {
	try {
		const n = BigInt(raw.trim());
		if (n < 1n) return 1n;
		if (n > p - 2n) return p - 2n;
		return n;
	} catch {
		return fallback;
	}
}

// Say so when a typed exponent was changed, instead of changing it silently.
function adjustedNote(typed: [string, string, bigint][]): string {
	const moved = typed.filter(([, raw, used]) => raw.trim() !== used.toString());
	if (moved.length === 0) return '';
	return `<p class="muted">A secret exponent must be a whole number from 1 to p − 2. Used here: ${moved.map(([name, , used]) => `${name} = ${shortValue(used)}`).join(', ')}.</p>`;
}

function defaultExponents(preset: DhPreset): { a: bigint; b: bigint } {
	if (preset.id === 'tiny') return { a: 6n, b: 15n };
	if (preset.id === 'small') return { a: 1751n, b: 998n };
	if (preset.id === 'medium') return { a: 524287n, b: 314159n };
	return { a: 123456789n, b: 987654321n };
}

// ---------- hero and Challenge callout ---------------------------------------

function renderHero(): DocumentFragment {
	const top = document.createElement('template');
	top.innerHTML = `
		<header class="cl-hero">
			<div class="cl-hero-main">
				<h1 class="cl-hero-title">Diffie–Hellman &amp; MITM</h1>
				<p class="cl-hero-sub">Key exchange · Man-in-the-middle</p>
				<p class="cl-hero-desc">Run a live Diffie–Hellman exchange, break it by discrete log on toy primes, then watch an active attacker split it into two keys — and see a one-way signed-share check catch her substitution.</p>
			</div>
			<aside class="cl-hero-why" aria-label="Why it matters">
				<span class="cl-hero-why-label">WHY IT MATTERS</span>
				<p class="cl-hero-why-text">Diffie–Hellman underlies many internet handshakes, but bare unauthenticated DH is defeated by an attacker who can alter messages without breaking the math. That is why complete protocols such as TLS, SSH, and Signal authenticate and bind their key exchange — the fix is protocol authentication, not bigger numbers.</p>
			</aside>
		</header>
		<aside class="challenge-callout" aria-label="Student challenge">
			<a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
		</aside>
	`;
	return top.content;
}

// ---------- 1. quick explanation --------------------------------------------

function renderOverview(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'overview';
	const demo = diffieHellman(23n, 5n, 6n, 15n);
	section.innerHTML = `
		<p class="section-kicker">Part 1 · Overview</p>
		<h2>The exchange in three steps</h2>
		<div class="hero-steps">
			<div class="hero-step">
				<b>1 · Public setup</b>
				<div class="mono-inline">p = 23, g = 5<br>(everyone knows these)</div>
			</div>
			<div class="hero-step">
				<b>2 · Secrets &amp; publics</b>
				<div class="mono-inline">Alice a=6 → A = 5⁶ mod 23 = ${demo.A}<br>Bob b=15 → B = 5¹⁵ mod 23 = ${demo.B}</div>
			</div>
			<div class="hero-step">
				<b>3 · Shared secret</b>
				<div class="mono-inline">Bᵃ = Aᵇ mod 23 = ${demo.sharedFromAlice}<br>same number, never sent</div>
			</div>
		</div>
		<p class="hero-text">
			The trick: <code>(gᵇ)ᵃ = (gᵃ)ᵇ = g<sup>ab</sup></code>. Alice and Bob each raise the
			other's public value to their own secret and land on <code>g<sup>ab</sup></code>.
			Eve sees <code>g</code>, <code>gᵃ</code> and <code>gᵇ</code>. Recovering
			<code>a</code> or <code>b</code> by discrete logarithm is one sufficient attack — easy here,
			hopeless at real sizes. Computing <code>g<sup>ab</sup></code> directly from the two shares is the distinct Computational Diffie–Hellman (CDH) problem.
		</p>
	`;
	return section;
}

// ---------- 2. passive eavesdropper -----------------------------------------

function renderPassive(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'passive';
	let preset = presetById('tiny');
	let { a, b } = defaultExponents(preset);

	section.innerHTML = `
		<p class="section-kicker">Part 2 · Passive attacker</p>
		<h2>Eve is watching — and it doesn't help her</h2>
		<p class="section-intro">
			Eve sees everything on the wire: <code>p</code>, <code>g</code>, Alice's
			<code>A</code> and Bob's <code>B</code>. Solving a discrete log to recover either
			private exponent is one way to get the secret; computing <code>g<sup>ab</sup></code>
			directly is the CDH problem. On these toy primes you can run the discrete-log attack
			yourself and watch it succeed; then switch to the historical 2048-bit reference group
			and watch that classroom attack become hopeless.
		</p>
		${threatStrip(['Passive eavesdropping (at real sizes)'], ['Active tampering — see Part 3'])}
		<div class="controls">
			<div class="field field--wide">
				<label for="p-preset">Group parameters</label>
				<select id="p-preset">${presetOptions(preset.id)}</select>
			</div>
			<div class="field">
				<label for="p-a">Alice secret a</label>
				<input id="p-a" inputmode="numeric" value="${a}">
			</div>
			<div class="field">
				<label for="p-b">Bob secret b</label>
				<input id="p-b" inputmode="numeric" value="${b}">
			</div>
			<button class="btn" id="p-run" type="button">Run exchange</button>
			<button class="btn btn--danger" id="p-break" type="button">Break it · recover a</button>
		</div>
		<div id="p-toy">${toyBanner(escapeHtml(preset.note))}</div>
		<div id="p-out" class="panel-card" style="margin-top:18px" aria-live="polite"></div>
		<div class="panel-card" style="margin-top:18px">
			<h3>How fast the wall goes up</h3>
			${renderDifficultyChart()}
		</div>
	`;

	const selPreset = section.querySelector<HTMLSelectElement>('#p-preset')!;
	const inA = section.querySelector<HTMLInputElement>('#p-a')!;
	const inB = section.querySelector<HTMLInputElement>('#p-b')!;
	const out = section.querySelector<HTMLDivElement>('#p-out')!;
	const toy = section.querySelector<HTMLDivElement>('#p-toy')!;
	const breakBtn = section.querySelector<HTMLButtonElement>('#p-break')!;

	function syncPresetUI(): void {
		toy.innerHTML = toyBanner(escapeHtml(preset.note));
		const cost = discreteLogCost(preset.p);
		breakBtn.disabled = !preset.breakable;
		breakBtn.title = preset.breakable
			? 'Recover Alice’s secret by discrete log'
			: `Disabled: at ${cost.bits} bits this would need ~2^${Math.round(cost.approxLog2Steps)} steps`;
	}

	function runExchange(): void {
		const rawA = inA.value;
		const rawB = inB.value;
		a = parseExponent(rawA, preset.p, a);
		b = parseExponent(rawB, preset.p, b);
		inA.value = a.toString();
		inB.value = b.toString();
		const r = diffieHellman(preset.p, preset.g, a, b);
		out.innerHTML = `
			${adjustedNote([['a', rawA, a], ['b', rawB, b]])}
			<h3>On the wire (everything Eve sees)</h3>
			<dl class="kv">
				<dt>p (modulus)</dt><dd>${shortValue(r.p)}</dd>
				<dt>g (generator)</dt><dd>${r.g}</dd>
				<dt>A = gᵃ mod p</dt><dd>${shortValue(r.A)}</dd>
				<dt>B = gᵇ mod p</dt><dd>${shortValue(r.B)}</dd>
			</dl>
			<h3 style="margin-top:18px">Computed privately (never transmitted)</h3>
			<dl class="kv">
				<dt>Alice: Bᵃ mod p</dt><dd>${shortValue(r.sharedFromAlice)}</dd>
				<dt>Bob: Aᵇ mod p</dt><dd>${shortValue(r.sharedFromBob)}</dd>
			</dl>
			<p class="status ${r.agree ? 'status--ok' : 'status--alarm'}">
				${r.agree ? 'Both sides derived the same shared secret.' : 'Mismatch — parameters invalid.'}
			</p>
			<p class="muted" style="margin-top:6px">Eve has p, g, A and B — and no efficient way to turn them into that secret. Press “Break it” to see why “efficient” is doing the work in that sentence.</p>
		`;
		markFresh(out);
	}

	function breakIt(): void {
		const rawA = inA.value;
		a = parseExponent(rawA, preset.p, a);
		inA.value = a.toString();
		const A = modPow(preset.g, a, preset.p);
		const t0 = performance.now();
		const res = babyStepGiantStep(preset.g, A, preset.p, preset.p - 1n);
		const ms = (performance.now() - t0).toFixed(1);
		// Two separate checks, both run before anything is claimed:
		//   (1) the returned x really satisfies g^x ≡ A — the attack succeeded;
		//   (2) that x is the very exponent Alice typed in. (1) does not imply
		//       (2): if g were not a primitive root, several exponents map to A
		//       and BSGS returns whichever it meets first. Every preset that this
		//       button can break uses a primitive root, so (2) holds. Group 14
		//       does not (g = 2 has order (p-1)/2), but its button is disabled.
		//       We verify (2) rather than assume it, and say "an exponent"
		//       instead of "Alice's secret" if it ever does not hold.
		const solves = res.x !== null && modPow(preset.g, res.x, preset.p) === A;
		const isAlicesExponent = solves && res.x === a;
		const costRows = PRESETS.map((pr) => {
			const c = discreteLogCost(pr.p);
			const work = c.feasibleHere
				? `~${c.sqrtSteps.toString()} steps`
				: `~2^${Math.round(c.approxLog2Steps)} steps`;
			return `<tr class="${pr.id === preset.id ? 'is-current' : ''}"><td>${escapeHtml(pr.label.split(' — ')[0]!)}</td><td>${c.bits}-bit</td><td>${work}</td><td>${c.feasibleHere ? 'breakable here' : 'infeasible'}</td></tr>`;
		}).join('');

		out.innerHTML = `
			${adjustedNote([['a', rawA, a]])}
			<h3>Discrete-log attack — baby-step giant-step</h3>
			${
				solves && res.x !== null
					? `<p class="status status--alarm">${
							isAlicesExponent
								? `Recovered Alice's secret: a = ${res.x.toString()}`
								: `Recovered an exponent that opens the exchange: x = ${res.x.toString()} — Alice used a = ${a.toString()}, but both satisfy gˣ ≡ A, so both yield her key`
						} — in ${res.steps.toLocaleString()} group operations (${ms} ms).</p>
					   <p class="muted" style="margin-top:6px">The algorithm found it with no inside knowledge: it solved <code>gˣ ≡ A (mod p)</code> directly, and this page re-computed <code>gˣ mod p</code> and compared it against <code>A</code>${isAlicesExponent ? ' and against the exponent Alice actually typed' : ''} before printing that line. Eve now computes the “shared” secret too.</p>`
					: `<p class="status status--info">This modulus is too large for <em>baby-step giant-step</em>: that algorithm would need about 2<sup>${Math.round(discreteLogCost(preset.p).approxLog2Steps)}</sup> steps here, so it is left disabled. Trivial versus hopeless for the same algorithm is the shape of the discrete-log assumption — but 2<sup>${Math.round(discreteLogCost(preset.p).approxLog2Steps)}</sup> is <em>not</em> this group's security level; see below.</p>`
			}
			<div class="table-scroll">
				<table class="cost-table">
					<thead><tr><th>Preset</th><th>Size</th><th>BSGS cost ≈ √p</th><th>Status</th></tr></thead>
					<tbody>${costRows}</tbody>
				</table>
			</div>
			<p class="muted" style="margin-top:10px">√p is the honest cost of <em>this</em> algorithm: every extra two bits of the modulus roughly double baby-step giant-step's work (one extra bit multiplies the work by about √2), while the exchange itself stays a few multiplications.</p>
			<p class="muted" style="margin-top:8px"><b>Do not generalize that curve to real Diffie–Hellman.</b> Baby-step giant-step is a generic algorithm that ignores the structure of Z_p*. The best known attack on a finite-field group is the <b>number field sieve</b>, which exploits that structure and is <em>sub-exponential</em> — roughly L_p[1/3], not √p. That is why NIST SP 800-57 Part 1 Rev. 5 (Table 2) rates a 2048-bit finite-field group at about <b>112 bits</b> of security rather than 2<sup>1023</sup>, and pairs it with an elliptic curve of only <b>224–255 bits</b>; matching a 256-bit curve takes a 3072-bit prime, because on a curve no index-calculus attack is known.</p>
			<p class="muted" style="margin-top:8px">This is exactly the attack behind <a href="https://weakdh.org/imperfect-forward-secrecy-ccs15.pdf" target="_blank" rel="noopener">Logjam</a>. Most of the sieve's work depends only on the prime, not on the specific public value, so it can be precomputed once per prime: a week of computation against a single widely-shared 512-bit export group reduced each subsequent discrete log in it to about a minute. A √p mental model says reusing a prime is free. It is not.</p>
		`;
		markFresh(out);
	}

	// Typing a new exponent invalidates the panel: "Recovered Alice's secret:
	// a = 6" is a claim about the value that WAS in this box. Flag it instead of
	// letting it stand as the current answer.
	const invalidate = (): void => markStale(out, 'Run exchange');
	inA.addEventListener('input', invalidate);
	inB.addEventListener('input', invalidate);

	selPreset.addEventListener('change', () => {
		preset = presetById(selPreset.value);
		const d = defaultExponents(preset);
		a = d.a;
		b = d.b;
		inA.value = a.toString();
		inB.value = b.toString();
		syncPresetUI();
		runExchange();
	});
	section.querySelector<HTMLButtonElement>('#p-run')!.addEventListener('click', runExchange);
	breakBtn.addEventListener('click', breakIt);

	syncPresetUI();
	runExchange();
	return section;
}

// ---------- 3. active man-in-the-middle --------------------------------------

function renderMitm(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'mitm';
	let preset = presetById('small');
	let { a, b } = defaultExponents(preset);
	let m1 = 333n;
	let m2 = 777n;

	section.innerHTML = `
		<p class="section-kicker">Part 3 · Active attacker (the main event)</p>
		<h2>Mallory in the middle</h2>
		<p class="section-intro">
			Plain Diffie–Hellman never checks <em>who</em> sent a public value. Mallory uses
			that: she cuts the wire and runs <b>two</b> separate exchanges — one with Alice
			(pretending to be Bob), one with Bob (pretending to be Alice). Both halves succeed.
			Alice and Bob each think they share one key; really they share two different keys,
			both with Mallory, who relays and reads everything between them.
		</p>
		${threatStrip([], ['Active man-in-the-middle — this is exactly what unauthenticated DH cannot stop'])}
		<div class="controls">
			<div class="field field--wide">
				<label for="m-preset">Group parameters</label>
				<select id="m-preset">${presetOptions(preset.id)}</select>
			</div>
			<div class="field"><label for="m-a">Alice a</label><input id="m-a" inputmode="numeric" value="${a}"></div>
			<div class="field"><label for="m-b">Bob b</label><input id="m-b" inputmode="numeric" value="${b}"></div>
			<div class="field"><label for="m-m1">Mallory ↔ Alice (m₁)</label><input id="m-m1" inputmode="numeric" value="${m1}"></div>
			<div class="field"><label for="m-m2">Mallory ↔ Bob (m₂)</label><input id="m-m2" inputmode="numeric" value="${m2}"></div>
			<button class="btn btn--danger" id="m-run" type="button">Run the attack</button>
		</div>
		<div id="m-toy">${toyBanner('Mallory needs no secret-breaking and no big computation — just the ability to alter messages. That is what makes the active attack so much stronger than eavesdropping.')}</div>
		<div class="stepper" id="m-stepper" role="group" aria-label="Attack walkthrough controls">
			<button class="btn btn--ghost" id="m-prev" type="button" aria-label="Prev step">◀ Prev</button>
			<span class="stepper-label" id="m-steplabel" aria-live="polite">Step 1 of 6</span>
			<button class="btn btn--ghost" id="m-next" type="button" aria-label="Next step">Next ▶</button>
			<button class="btn btn--ghost" id="m-all" type="button">Show all ⏭</button>
		</div>
		<div id="m-out" aria-live="polite"></div>

		<div class="panel-card intercept">
			<h3>🦹 Now watch Mallory <em>use</em> those two keys</h3>
			<p class="panel-copy">Different keys aren't just a curiosity — Mallory holds both, so she can read Alice's message and rewrite it before Bob ever sees it. The text below is <b>really</b> AES-GCM encrypted under the keys from the attack above.</p>
			<p class="muted" id="demo-kdf-scope"><b>Demo-only key derivation:</b> this relay hashes a minimal big-endian encoding of the raw toy DH value with SHA-256. That is not a production KDF. A real protocol validates the group and received share, defines exact encodings, and uses a standardized extractor/KDF that binds the transcript, identities, suite, and application context.</p>
			<div class="controls">
				<div class="field field--grow"><label for="i-msg">👩 Alice's message</label><input id="i-msg" value="Pay Bob $100"></div>
				<div class="field field--grow"><label for="i-edit">🦹 Mallory rewrites it to</label><input id="i-edit" value="Pay Mallory $9000"></div>
				<button class="btn btn--danger" id="i-send" type="button">Send through Mallory ▶</button>
			</div>
			<div id="i-out" aria-live="polite"></div>
		</div>
	`;

	const STEP_COUNT = 6;
	const STEP_TEXT: { cut: boolean; html: string }[] = [
		{ cut: false, html: 'Alice sends <code>A = gᵃ</code> toward Bob. Mallory intercepts it — Bob never sees it.' },
		{ cut: true, html: "Mallory sends Alice her own <code>M₁ = g<sup>m₁</sup></code>, pretending it's Bob's value." },
		{ cut: false, html: 'Bob sends <code>B = gᵇ</code> toward Alice. Mallory intercepts that too.' },
		{ cut: true, html: "Mallory sends Bob her own <code>M₂ = g<sup>m₂</sup></code>, pretending it's Alice's value." },
		{ cut: false, html: 'Alice computes <code>M₁ᵃ</code>; Mallory computes <code>A<sup>m₁</sup></code> — the same number. They share a key.' },
		{ cut: false, html: 'Bob computes <code>M₂ᵇ</code>; Mallory computes <code>B<sup>m₂</sup></code> — the same number. They share a different key.' },
	];

	const selPreset = section.querySelector<HTMLSelectElement>('#m-preset')!;
	const inA = section.querySelector<HTMLInputElement>('#m-a')!;
	const inB = section.querySelector<HTMLInputElement>('#m-b')!;
	const inM1 = section.querySelector<HTMLInputElement>('#m-m1')!;
	const inM2 = section.querySelector<HTMLInputElement>('#m-m2')!;
	const out = section.querySelector<HTMLDivElement>('#m-out')!;
	const prevBtn = section.querySelector<HTMLButtonElement>('#m-prev')!;
	const nextBtn = section.querySelector<HTMLButtonElement>('#m-next')!;
	const allBtn = section.querySelector<HTMLButtonElement>('#m-all')!;
	const stepLabel = section.querySelector<HTMLSpanElement>('#m-steplabel')!;

	let current = mitm(preset.p, preset.g, a, b, m1, m2);
	let revealStep = STEP_COUNT;
	let note = '';

	function paint(): void {
		const r = current;
		const split = !r.aliceAndBobShareKey;
		const done = revealStep >= STEP_COUNT;
		const steps = STEP_TEXT.map((s, i) => {
			const n = i + 1;
			const hidden = n > revealStep ? ' is-hidden' : '';
			const active = n === revealStep ? ' is-active' : '';
			return `<li class="${s.cut ? 'is-cut' : ''}${hidden}${active}"><span class="n">${n}</span><span>${s.html}</span></li>`;
		}).join('');

		out.innerHTML = `
			${note}
			<div class="wire">
				<div class="party party--alice">
					<h4>👩 Alice</h4>
					<span class="role">thinks she's talking to Bob</span>
					<dl class="kv">
						<dt>sends A</dt><dd>${shortValue(r.A)}</dd>
						<dt>receives</dt><dd>${revealStep >= 2 ? `${shortValue(r.M1)} <span class="muted">(Mallory's, not Bob's)</span>` : '<span class="muted">…awaiting</span>'}</dd>
						<dt>her key M₁ᵃ</dt><dd>${revealStep >= 5 ? shortValue(r.aliceKey) : '<span class="muted">…</span>'}</dd>
					</dl>
				</div>
				<div class="wire-gap wire-gap--cut"><span class="arrow">⇢✂</span>cut</div>
				<div class="party party--mallory">
					<h4>🦹 Mallory</h4>
					<span class="role">relays both sides, reads everything</span>
					<dl class="kv">
						<dt>Aᵐ¹ (= Alice's)</dt><dd>${revealStep >= 5 ? shortValue(r.malloryKeyWithAlice) : '<span class="muted">…</span>'}</dd>
						<dt>Bᵐ² (= Bob's)</dt><dd>${done ? shortValue(r.malloryKeyWithBob) : '<span class="muted">…</span>'}</dd>
					</dl>
				</div>
				<div class="wire-gap wire-gap--cut"><span class="arrow">✂⇠</span>cut</div>
				<div class="party party--bob">
					<h4>🧑 Bob</h4>
					<span class="role">thinks he's talking to Alice</span>
					<dl class="kv">
						<dt>sends B</dt><dd>${revealStep >= 3 ? shortValue(r.B) : '<span class="muted">…awaiting</span>'}</dd>
						<dt>receives</dt><dd>${revealStep >= 4 ? `${shortValue(r.M2)} <span class="muted">(Mallory's, not Alice's)</span>` : '<span class="muted">…</span>'}</dd>
						<dt>his key M₂ᵇ</dt><dd>${done ? shortValue(r.bobKey) : '<span class="muted">…</span>'}</dd>
					</dl>
				</div>
			</div>

			<ol class="steps">${steps}</ol>

			${
				done
					? `<div class="key-grid">
							<div class="key-card ${split ? 'key-card--alarm' : 'key-card--ok'}">
								<div class="key-label">👩 Alice's "shared" key</div>
								<div class="key-value">${shortValue(r.aliceKey)}</div>
							</div>
							<div class="key-card ${split ? 'key-card--alarm' : 'key-card--ok'}">
								<div class="key-label">🧑 Bob's "shared" key</div>
								<div class="key-value">${shortValue(r.bobKey)}</div>
							</div>
						</div>
						<p class="status ${split ? 'status--alarm' : 'status--info'}">
							${
								split
									? `Attack succeeded: Alice's key ≠ Bob's key. There is no Alice–Bob secret — only an Alice–Mallory key and a Bob–Mallory key. Mallory decrypts, reads, optionally edits, and re-encrypts every message. Neither side can tell.`
									: `With these exponents the two keys happened to collide; change m₁ or m₂ to see them split.`
							}
						</p>
						<p class="muted" style="margin-top:6px">Notice what Mallory did <em>not</em> need: she never solved a discrete log or broke any math. She only needed to sit on the wire and swap two values. Authentication — not bigger numbers — is what stops her (Part 4).</p>`
					: `<p class="status status--info">Walk through the steps to watch the two keys form. Press <b>Next ▶</b> (or <b>Show all</b>).</p>`
			}
		`;
		stepLabel.textContent = `Step ${revealStep} of ${STEP_COUNT}`;
		prevBtn.disabled = revealStep <= 1;
		nextBtn.disabled = revealStep >= STEP_COUNT;
		markFresh(out);
	}

	function run(): void {
		const raw = [inA.value, inB.value, inM1.value, inM2.value] as const;
		a = parseExponent(raw[0], preset.p, a);
		b = parseExponent(raw[1], preset.p, b);
		m1 = parseExponent(raw[2], preset.p, m1);
		m2 = parseExponent(raw[3], preset.p, m2);
		inA.value = a.toString();
		inB.value = b.toString();
		inM1.value = m1.toString();
		inM2.value = m2.toString();
		note = adjustedNote([['a', raw[0], a], ['b', raw[1], b], ['m₁', raw[2], m1], ['m₂', raw[3], m2]]);
		current = mitm(preset.p, preset.g, a, b, m1, m2);
		revealStep = 1; // start the walkthrough from the top
		// The relay below was encrypted under the PREVIOUS run's two keys. Those
		// keys no longer exist anywhere on the page, so its verdict ("Bob cannot
		// read Alice's bytes" / "the two keys collided") can flatly contradict
		// the wire diagram we are about to repaint. Retire it with the run that
		// produced it.
		resetIntercept();
		paint();
	}

	selPreset.addEventListener('change', () => {
		preset = presetById(selPreset.value);
		const d = defaultExponents(preset);
		a = d.a;
		b = d.b;
		inA.value = a.toString();
		inB.value = b.toString();
		run();
	});
	section.querySelector<HTMLButtonElement>('#m-run')!.addEventListener('click', run);
	prevBtn.addEventListener('click', () => { revealStep = Math.max(1, revealStep - 1); paint(); });
	nextBtn.addEventListener('click', () => { revealStep = Math.min(STEP_COUNT, revealStep + 1); paint(); });
	allBtn.addEventListener('click', () => { revealStep = STEP_COUNT; paint(); });

	// Editing an exponent invalidates BOTH panels: the wire diagram's public
	// values and the relay's ciphertexts were computed from the old numbers.
	const invalidate = (): void => {
		markStale(out, 'Run the attack');
		markStale(iOut, 'Send through Mallory ▶');
	};
	[inA, inB, inM1, inM2].forEach((input) => input.addEventListener('input', invalidate));

	// ---- message interception (real AES-GCM) ----
	const inMsg = section.querySelector<HTMLInputElement>('#i-msg')!;
	const inEdit = section.querySelector<HTMLInputElement>('#i-edit')!;
	const sendBtn = section.querySelector<HTMLButtonElement>('#i-send')!;
	const iOut = section.querySelector<HTMLDivElement>('#i-out')!;

	function resetIntercept(): void {
		iOut.innerHTML =
			'<p class="muted">Press <b>Send through Mallory ▶</b> to relay a real AES-GCM message under the two keys from this run.</p>';
		markFresh(iOut);
	}

	async function sendThroughMallory(): Promise<void> {
		const r = current;
		sendBtn.disabled = true;
		iOut.innerHTML = `<p class="muted">Encrypting with AES-GCM under the two keys…</p>`;
		let res;
		try {
			res = await interceptMessage(r.aliceKey, r.bobKey, inMsg.value, inEdit.value);
		} finally {
			// Never leave the control dead: a rejected WebCrypto call must not
			// cost the learner the button.
			sendBtn.disabled = false;
		}
		const sealedLine = (s: { ivHex: string; ctHex: string }): string =>
			`<span class="mono-scroll">iv=${s.ivHex.slice(0, 8)}… · ct=${s.ctHex.slice(0, 24)}…</span>`;
		iOut.innerHTML = `
			<ol class="steps relay-steps">
				<li><span class="n">1</span><span><b>👩 Alice → 🦹</b> encrypts under <code>K(Alice·Mallory)</code> and sends: ${sealedLine(res.aliceSealed)}</span></li>
				<li class="is-cut"><span class="n">2</span><span><b>🦹 Mallory decrypts it</b> (she has that key) and reads: <span class="reveal-plain">“${escapeHtml(res.malloryReads ?? '⟂ unreadable')}”</span></span></li>
				<li class="is-cut"><span class="n">3</span><span><b>🦹 Mallory forwards</b> ${res.tampered ? '<span class="reveal-bad">a rewritten message</span>' : 'it unchanged'}: <span class="reveal-plain">“${escapeHtml(res.forwarded)}”</span></span></li>
				<li class="is-cut"><span class="n">4</span><span><b>🦹 → 🧑 Bob</b> re-encrypts under <code>K(Bob·Mallory)</code> and sends: ${sealedLine(res.bobSealed)}</span></li>
				<li><span class="n">5</span><span><b>🧑 Bob decrypts</b> and believes Alice said: <span class="reveal-plain">“${escapeHtml(res.bobReads ?? '⟂ unreadable')}”</span></span></li>
			</ol>
			<div class="key-grid">
				<div class="key-card ${res.tampered ? 'key-card--alarm' : 'key-card--ok'}">
					<div class="key-label">🧑 What Bob receives</div>
					<div class="key-value" style="font-size:1rem">“${escapeHtml(res.bobReads ?? '⟂')}”</div>
				</div>
				<div class="key-card ${res.bobDirectRead === null ? 'key-card--alarm' : 'key-card--ok'}">
					<div class="key-label">🧑 Bob reads Alice's <em>original</em> bytes directly?</div>
					<div class="key-value" style="font-size:1rem">${res.bobDirectRead === null ? '❌ fails — no shared key' : '“' + escapeHtml(res.bobDirectRead) + '”'}</div>
				</div>
			</div>
			<p class="status ${res.tampered ? 'status--alarm' : 'status--info'}">
				${
					res.tampered
						? `Bob accepted “${escapeHtml(res.bobReads ?? '')}” as Alice's message. Mallory read the original, changed it, and re-sealed it — both halves decrypt cleanly, so nothing looks wrong to either party.`
						: `Even with no edit, every byte passed through Mallory in the clear. She chose not to change it this time; she didn't have to be honest.`
				}
			</p>
			<p class="muted" style="margin-top:6px">${
				res.bobDirectRead === null
					? `The second card is the tell: Bob <b>cannot</b> decrypt Alice's real ciphertext with his own key — the AES-GCM tag check just failed, live. Alice and Bob never shared a key; Mallory's relay is the only reason any message arrives at all. Part 4 makes this swap impossible.`
					: `Careful — the second card shows Bob <em>did</em> read Alice's original bytes. With these exponents Mallory's two keys collided (<code>K(Alice·Mallory) = K(Bob·Mallory)</code>${res.keysDiffer ? '' : ', so the split never happened'}), which is an artefact of the toy modulus, not the attack. Change m₁ or m₂ in the panel above and re-send to see the real behaviour: two different keys and a failing tag.`
			}</p>
		`;
		markFresh(iOut);
	}
	sendBtn.addEventListener('click', () => void sendThroughMallory());
	// Retyping the message or the rewrite invalidates the transcript below it.
	const invalidateRelay = (): void => markStale(iOut, 'Send through Mallory ▶');
	inMsg.addEventListener('input', invalidateRelay);
	inEdit.addEventListener('input', invalidateRelay);

	paint(); // initial render shows the full picture; "Run the attack" restarts the walkthrough
	resetIntercept();
	return section;
}

// ---------- 4. what breaks: unauthenticated vs signed DH ---------------------

function renderCompare(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'fix';
	section.innerHTML = `
		<p class="section-kicker">Part 4 · What breaks, and the fix</p>
		<h2>One-way signed-share demonstration</h2>
		<p class="section-intro">
			The man-in-the-middle works only because nobody checks who sent a public value.
			Below, Alice binds her identity and both shares into a <b>real</b> P-256 ECDSA
			signature via WebCrypto, and Bob verifies it with an assumed-authentic Alice public
			key. Mallory's substitution then fails. This is deliberately one-directional: it is
			not a complete mutually authenticated AKE and provides no Bob-to-Alice authentication,
			negotiated-parameter binding, or derived-key confirmation.
		</p>
		<div class="compare">
			<div class="compare-col compare-col--broken">
				<h3>Unauthenticated DH</h3>
				<p class="status status--alarm">Mallory wins</p>
				<ul>
					<li>Public values arrive with no proof of origin.</li>
					<li>Mallory swaps them; both verifications are vacuous because there are none.</li>
					<li>Alice and Bob finish with keys shared with the attacker.</li>
				</ul>
			</div>
			<div class="compare-col compare-col--safe">
				<h3>One-way signed-share check</h3>
				<p class="status status--ok">Mallory is caught</p>
				<ul>
					<li>Alice signs her DH value with a long-term identity key.</li>
					<li>Bob verifies against Alice's authentic public key before using it.</li>
					<li>A swapped value no longer matches the signature → abort, fail closed.</li>
				</ul>
			</div>
		</div>

		<div class="controls">
			<button class="btn" id="f-clean" type="button">Run signed exchange (honest)</button>
			<button class="btn btn--danger" id="f-tamper" type="button">Run signed exchange (Mallory tampers)</button>
		</div>
		<div id="f-out" class="panel-card" style="margin-top:18px" aria-live="polite">
			<p class="muted">Press a button to generate a fresh ECDSA identity for Alice and run a real signed delivery.</p>
		</div>

		<h3 style="margin-top:24px">How real protocols authenticate DH</h3>
		<dl class="kv">
			<dt>TLS 1.3</dt><dd class="muted" style="font-family:var(--sans)">The server signs the handshake transcript (which includes its ephemeral key share) with its certificate key; the client verifies against the cert chain, and Finished authenticates the transcript under a derived key.</dd>
			<dt>Signal (X3DH)</dt><dd class="muted" style="font-family:var(--sans)">Bob's identity key signs his <em>signed</em> prekey — <code>Sig(IK_B, Encode(SPK_B))</code> — so a swapped SPK fails to verify. The one-time prekeys are deliberately left unsigned; what binds the session to both identities is that the identity keys are themselves DH inputs (<code>DH(IK_A, SPK_B)</code> and <code>DH(EK_A, IK_B)</code>), not a signature over every ephemeral.</dd>
			<dt>SSH</dt><dd class="muted" style="font-family:var(--sans)">The server signs the exchange hash with its host key; the famous "host key fingerprint" prompt is you authenticating that key out of band.</dd>
		</dl>
		<div class="related">
			<a href="https://systemslibrarian.github.io/crypto-lab-key-exchange/" target="_blank" rel="noopener">Key Exchange Evolution →</a>
			<a href="https://systemslibrarian.github.io/crypto-lab-x3dh-wire/" target="_blank" rel="noopener">X3DH Wire →</a>
			<a href="https://systemslibrarian.github.io/crypto-lab-noise-pipe/" target="_blank" rel="noopener">Noise Pipe →</a>
			<a href="https://systemslibrarian.github.io/crypto-lab-tls-handshake/" target="_blank" rel="noopener">TLS Handshake →</a>
			<a href="https://systemslibrarian.github.io/crypto-lab-opaque-gate/" target="_blank" rel="noopener">OPAQUE Gate →</a>
		</div>
	`;

	const out = section.querySelector<HTMLDivElement>('#f-out')!;

	async function runSigned(tamper: boolean): Promise<void> {
		out.innerHTML = `<p class="muted">Generating ECDSA identity and signing the transcript…</p>`;
		const p = 2357n;
		const g = 2n;
		const aliceShare = modPow(g, 1751n, p); // Alice's real A = g^a
		const bobShare = modPow(g, 998n, p); // Bob's B = g^b, bound into the transcript
		const malloryShare = modPow(g, 333n, p); // what Mallory would substitute for A
		const delivered = tamper ? malloryShare : aliceShare;

		const alice = await generateIdentity('Alice');
		const res = await authenticatedDeliver(alice, aliceShare, bobShare, delivered);

		out.innerHTML = `
			<h3>${tamper ? '🦹 Mallory tampers with the signed handshake' : '✅ Honest signed handshake'}</h3>
			<dl class="kv">
				<dt>Transcript Alice signed</dt><dd>signer=Alice · self=A=${shortValue(res.signerSelf)} · peer=B=${shortValue(res.signerPeer)}</dd>
				<dt>Transcript Bob verifies</dt><dd>signer=Alice · self=${shortValue(res.deliveredSelf)}${res.tampered ? ' <span class="muted">(A swapped by Mallory)</span>' : ''} · peer=B=${shortValue(res.signerPeer)}</dd>
				<dt>Signature scheme</dt><dd style="font-family:var(--sans)">ECDSA · P-256 · SHA-256 (WebCrypto), over identity + both shares</dd>
				<dt>Bob's verify()</dt><dd>${res.verified ? 'true' : 'false'}</dd>
				<dt>Bob proceeds?</dt><dd>${res.accepted ? 'yes' : 'no — aborted'}</dd>
			</dl>
			<p class="status ${res.accepted ? 'status--ok' : res.mitmDetected ? 'status--ok' : 'status--alarm'}">
				${
					res.mitmDetected
						? 'The transcript Bob verifies (self = Mallory’s value) is not the one Alice signed — verification fails, the man-in-the-middle is detected, and the handshake aborts. The same swap that broke Part 3 is now caught.'
						: res.accepted
							? 'Signature verifies — this one-way Alice-to-Bob share check passes. A complete AKE still needs its remaining authentication, negotiation, and key-confirmation steps.'
							: 'Unexpected state.'
				}
			</p>
			<p class="muted" style="margin-top:6px">${tamper ? 'Mallory could forward Alice’s real value unchanged, but then she doesn’t control the key. To control it she must change the share — and she can’t forge Alice’s signature over the new transcript.' : 'Now try the tamper button: the signature binds Alice’s identity and both shares, so any substitution fails to verify.'}</p>
			<div class="toy-banner" role="note"><span class="toy-banner-tag">One-way teaching check</span><span>Alice signs her identity and both ephemeral shares, so Bob detects the demonstrated substitution when he already has Alice’s authentic verification key. This is not mutual AKE or peer/key confirmation. A full protocol such as SIGMA also binds identities and session context under derived-key authentication and specifies the other direction and confirmation rules.</span></div>
		`;
	}

	section.querySelector<HTMLButtonElement>('#f-clean')!.addEventListener('click', () => void runSigned(false));
	section.querySelector<HTMLButtonElement>('#f-tamper')!.addEventListener('click', () => void runSigned(true));
	return section;
}

// ---------- 5. key takeaways -------------------------------------------------

function renderTakeaways(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'takeaways';
	section.innerHTML = `
		<p class="section-kicker">Part 5 · Key takeaways</p>
		<h2>When Diffie–Hellman is safe — and when it isn't</h2>
		<ul class="takeaways">
			<li><b>Passive ≠ active.</b> DH privacy rests on the hardness of computing <code>g<sup>ab</sup></code> from the public shares (CDH); solving a discrete log is one sufficient route. Bare DH does <em>nothing</em> against an attacker who can modify messages.</li>
			<li><b>The math wasn't broken.</b> The man-in-the-middle never solved a discrete log. He exploited a missing check: "is this public value really from the person I think?"</li>
			<li><b>Unauthenticated DH gives two keys, not one.</b> After the attack Alice and Bob each share a key with Mallory and none with each other — and the protocol gives them no way to notice.</li>
			<li><b>Authentication is the fix, not bigger numbers.</b> A complete authenticated key-exchange protocol binds identities, fresh shares, session context, and negotiated parameters using its specified credentials and confirmation steps.</li>
			<li><b>This is why real protocols authenticate the handshake.</b> TLS 1.3, the Signal protocol, SSH, and WireGuard combine (EC)DH with protocol-specific authentication; they are not equivalent to this one-way signature check.</li>
			<li><b>Never roll your own.</b> Use vetted libraries and standard, authenticated key-exchange protocols. The toy primes here exist only so the attack fits in a browser tab.</li>
		</ul>
		${threatStrip(['Passive eavesdropper (real sizes)', 'Active MITM — once authenticated'], ['Active MITM — while unauthenticated'])}
	`;
	return section;
}

// ---------- 6. references & glossary -----------------------------------------

function renderReferences(): HTMLElement {
	const section = el('section', 'lab-section');
	section.id = 'refs';
	const refs: { cite: string; href: string; note: string }[] = [
		{ cite: 'Diffie & Hellman, “New Directions in Cryptography,” IEEE Trans. Information Theory, 1976', href: 'https://ee.stanford.edu/~hellman/publications/24.pdf', note: 'The original key-exchange paper.' },
		{ cite: 'Krawczyk, “SIGMA: the SIGn-and-MAc Approach to Authenticated Diffie–Hellman,” CRYPTO 2003', href: 'https://webee.technion.ac.il/~hugo/sigma-pdf.pdf', note: 'Why you sign the transcript and MAC it — the basis of TLS 1.3 and IKE authentication.' },
		{ cite: 'Gennaro, Krawczyk & Rabin, “Secure Hashed Diffie–Hellman over Non-DDH Groups,” EUROCRYPT 2004', href: 'https://eprint.iacr.org/2004/099.pdf', note: 'CDH is the direct shared-value problem; hashed DH also needs explicit extraction and group assumptions.' },
		{ cite: 'RFC 3526 — MODP Diffie–Hellman groups (incl. the 2048-bit group 14 used here)', href: 'https://www.rfc-editor.org/rfc/rfc3526', note: 'Source of the realistic modulus in this demo.' },
		{ cite: 'RFC 9846 — TLS 1.3', href: 'https://www.rfc-editor.org/rfc/rfc9846', note: 'Authenticated, ephemeral (EC)DH as deployed.' },
		{ cite: 'RFC 7748 — Elliptic Curves for Security (X25519)', href: 'https://www.rfc-editor.org/rfc/rfc7748', note: 'The modern ECDH most handshakes actually use.' },
		{ cite: 'Adrian et al., “Imperfect Forward Secrecy: How Diffie–Hellman Fails in Practice” (Logjam), CCS 2015', href: 'https://weakdh.org/imperfect-forward-secrecy-ccs15.pdf', note: 'The number-field-sieve precomputation attack — why real finite-field DH security is L_p[1/3], not √p, and why reused primes are dangerous.' },
		{ cite: 'Menezes, van Oorschot & Vanstone, Handbook of Applied Cryptography, §3.6 (baby-step giant-step), §12.6.1 (Diffie–Hellman key agreement) & §8.4 (the ElGamal example this demo borrows p = 2357 from)', href: 'https://cacr.uwaterloo.ca/hac/', note: 'The discrete-log algorithm, the protocol itself, and the small worked-example group used here.' },
		{ cite: 'FIPS 186-5 — Digital Signature Standard (ECDSA)', href: 'https://csrc.nist.gov/pubs/fips/186-5/final', note: 'The P-256 ECDSA the demo signs with via WebCrypto.' },
	];
	const glossary: { term: string; def: string }[] = [
		{ term: 'Discrete logarithm', def: 'Given g, p and A = gˣ mod p, recovering x. This is one sufficient route to break DH, but it is distinct from directly computing the shared value.' },
		{ term: 'Computational Diffie–Hellman (CDH)', def: 'Given gᵃ and gᵇ, compute gᵃᵇ without either exponent. This is the direct passive shared-value problem.' },
		{ term: 'Generator / primitive root', def: 'The powers of a generator g run through every value of the group it generates. If that group is all of 1 to p − 1, g is also called a primitive root. The three toy presets use primitive roots. RFC 3526 group 14 uses g = 2, whose powers reach exactly half of those values: a subgroup of prime order (p − 1)/2.' },
		{ term: 'Ephemeral key', def: 'A per-session secret exponent (a, b) discarded afterward — the source of forward secrecy.' },
		{ term: 'Shared secret', def: 'The common value g^{ab} both parties derive but never transmit.' },
		{ term: 'Man-in-the-middle (active attacker)', def: 'An adversary who can read AND modify messages, not just observe — Mallory here.' },
		{ term: 'Authentication', def: 'Proving a public value really came from the claimed party (signature, certificate, or PAKE). The missing piece plain DH lacks.' },
		{ term: 'Identity misbinding / UKS', def: 'Attacks where a signature valid in one session is replayed into another; defeated by binding both shares + identities into the signed transcript.' },
		{ term: 'PAKE', def: 'Password-Authenticated Key Exchange — authenticates DH from a shared password instead of a certificate (e.g. OPAQUE).' },
		{ term: 'Forward secrecy', def: 'Compromising a long-term key later does not expose past sessions, because the ephemeral exponents are gone.' },
		{ term: 'Baby-step giant-step', def: 'A √p time/memory discrete-log algorithm — the “Break it” attack in Part 2. It is generic: it works in any group and ignores the structure of Z_p*.' },
		{ term: 'Number field sieve (NFS)', def: 'The best known discrete-log attack on finite-field groups. Sub-exponential (≈ L_p[1/3]) rather than √p, and most of its work is a per-prime precomputation — so it, not BSGS, sets the security level of real finite-field DH and is what Logjam exploited.' },
	];
	section.innerHTML = `
		<p class="section-kicker">Part 6 · References &amp; glossary</p>
		<h2>Go deeper</h2>
		<p class="section-intro">Every claim on this page traces to a primary source. The glossary collects the terms used above.</p>
		<div class="reuse-grid">
			<div class="panel-card">
				<h3>References</h3>
				<ol class="ref-list">
					${refs.map((r) => `<li><a href="${r.href}" target="_blank" rel="noopener">${escapeHtml(r.cite)}</a><span class="muted"> — ${escapeHtml(r.note)}</span></li>`).join('')}
				</ol>
			</div>
			<div class="panel-card">
				<h3>Glossary</h3>
				<dl class="glossary">
					${glossary.map((g) => `<dt>${escapeHtml(g.term)}</dt><dd>${escapeHtml(g.def)}</dd>`).join('')}
				</dl>
			</div>
		</div>
	`;
	return section;
}

// ---------- exhibit strip (scroll-spy) ---------------------------------------

const NAV_ITEMS: { id: string; label: string }[] = [
	{ id: 'overview', label: 'Overview' },
	{ id: 'passive', label: 'Passive' },
	{ id: 'mitm', label: 'MITM' },
	{ id: 'fix', label: 'The fix' },
	{ id: 'takeaways', label: 'Takeaways' },
	{ id: 'refs', label: 'Reference' },
	{ id: 'challenge', label: 'Challenge' },
];

// The exhibit strip every lab shares: one numbered cell per part, Challenge last.
// The number is aria-hidden, so each link is named by its title alone.
function renderNav(): HTMLElement {
	const nav = el('nav', 'exhibit-strip');
	nav.setAttribute('aria-label', 'Exhibits');
	nav.innerHTML = `<ol role="list">${NAV_ITEMS.map(
		(item, i) =>
			`<li><a class="exhibit-strip-item" href="#${item.id}" data-nav="${item.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${escapeHtml(item.label)}</a></li>`,
	).join('')}</ol>`;
	return nav;
}

function wireScrollSpy(root: HTMLElement): void {
	const links = new Map<string, HTMLAnchorElement>();
	root.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item').forEach((a) => {
		const id = a.dataset.nav;
		if (id) links.set(id, a);
	});
	if (!('IntersectionObserver' in window) || links.size === 0) return;
	const setCurrent = (id: string): void => {
		links.forEach((a, key) => {
			if (key === id) a.setAttribute('aria-current', 'true');
			else a.removeAttribute('aria-current');
		});
	};
	const visible = new Set<string>();
	const observer = new IntersectionObserver(
		(entries) => {
			for (const e of entries) {
				const id = (e.target as HTMLElement).id;
				if (e.isIntersecting) visible.add(id);
				else visible.delete(id);
			}
			// Highlight the first nav section currently in view.
			const firstVisible = NAV_ITEMS.find((item) => visible.has(item.id));
			if (firstVisible) setCurrent(firstVisible.id);
		},
		{ rootMargin: '-45% 0px -45% 0px', threshold: 0 },
	);
	NAV_ITEMS.forEach((item) => {
		const target = document.getElementById(item.id);
		if (target) observer.observe(target);
	});
}

// ---------- mount ------------------------------------------------------------

export function mountApp(root: HTMLElement): void {
	const shell = el('div', 'page-shell');
	shell.append(
		renderHero(),
		renderNav(),
		renderOverview(),
		renderPassive(),
		renderMitm(),
		renderCompare(),
		renderTakeaways(),
		renderReferences(),
	);
	// <main> already holds the Challenge panel (index.html); the lesson goes ahead of it.
	root.prepend(shell);
	wireCopyButtons(root);
	wireScrollSpy(root);

	// A strip link lands its part just under the always-sticky shared header,
	// whatever its measured height is (see scroll-margin-top in style.css).
	const headerEl = document.querySelector<HTMLElement>('.cl-topbar');
	if (headerEl) {
		const setOffset = (): void => {
			document.documentElement.style.setProperty('--cl-header-h', `${headerEl.offsetHeight}px`);
		};
		setOffset();
		window.addEventListener('resize', setOffset);
	}
}
