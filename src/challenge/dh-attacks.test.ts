import type { StudentGame, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/dh-attacks.json';
import {
	babyStepGiantStep,
	decryptMessage,
	diffieHellman,
	discreteLogCost,
	encryptMessage,
	generateIdentity,
	isProbablePrime,
	mitm,
	modPow,
	presetById,
	sessionKeyFromSecret,
	transcriptBytes,
} from '../engine.ts';
import {
	BOB_CALLS,
	DATA_LIMIT,
	EXPONENT_BYTES,
	EXPONENT_GROUP,
	FREE_LIMIT,
	INFO_LIMIT,
	MESSAGE_BYTES,
	RELAY_GROUP,
	SHARE_CALLS,
	aliceSeals,
	bobOpens,
	createExponentGame,
	createRelayGame,
	evaluateExponent,
	evaluateRelay,
	explainExponent,
	explainRelay,
	newRelayState,
	randomExponent,
	type Delivery,
	type RelayEvaluation,
	type RelayState,
} from './dh-attacks.ts';

type Sealed = { iv: Uint8Array; ciphertext: Uint8Array };
type Game = StudentGame<Uint8Array>;

const { relay, exponent, published } = fixture;
const { p, g } = RELAY_GROUP;
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const hex = (text: string): Uint8Array => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const toHex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const big = (text: string): bigint => BigInt(`0x${text}`);
const toExponentBytes = (x: bigint): Uint8Array => hex(x.toString(16).padStart(2 * EXPONENT_BYTES, '0'));

/** The relay methods, called with the argument shapes that the Python runner sends. */
function methods(game: Game) {
	const call = async <T>(name: string, argument: unknown): Promise<T> => await game.oracles[name]!(argument) as unknown as T;
	return {
		info: () => call<{ p: number; g: number; A: number; B: number }>('info', []),
		send: (toAlice: bigint, toBob: bigint) => call<Sealed>('send_shares', [Number(toAlice), Number(toBob)]),
		decrypt: (shared: bigint, { iv, ciphertext }: Sealed) => call<Uint8Array>('decrypt', [Number(shared), iv, ciphertext]),
		encrypt: (shared: bigint, message: Uint8Array) => call<Sealed>('encrypt', [Number(shared), message]),
		toBob: ({ iv, ciphertext }: Sealed) => call<boolean>('send_to_bob', [iv, ciphertext]),
	};
}

/** The idea of the worked solution. `honest` passes the real shares on, which is the control. */
async function attack(game: Game, honest = false): Promise<Uint8Array> {
	const oracle = methods(game);
	const facts = await oracle.info();
	const [A, B] = [BigInt(facts.A), BigInt(facts.B)];
	const [m1, m2] = [randomExponent(p), randomExponent(p)];
	const sealed = honest ? await oracle.send(B, A) : await oracle.send(modPow(g, m1, p), modPow(g, m2, p));
	const message = await oracle.decrypt(modPow(A, m1, p), sealed);
	await oracle.toBob(await oracle.encrypt(modPow(B, m2, p), message));
	return message;
}

const alice = await generateIdentity('Alice');
const fixed: RelayState = { a: BigInt(relay.a), b: BigInt(relay.b), message: relay.message, alice };
const [A, B, M1, M2] = [relay.A, relay.B, relay.M1, relay.M2].map(BigInt) as [bigint, bigint, bigint, bigint];
const right = utf8(relay.message);
const good: Delivery = { toAlice: M1, toBob: M2, bobReads: relay.message };

describe('Diffie-Hellman attack Challenge', () => {
	it('pins the groups, the limits, the methods and the public values that info() gives', async () => {
		expect([SHARE_CALLS, BOB_CALLS, FREE_LIMIT, INFO_LIMIT]).toEqual([1, 1, 32, 8]);
		expect([MESSAGE_BYTES, DATA_LIMIT, EXPONENT_BYTES]).toEqual([40, 1024, 5]);
		expect(RELAY_GROUP).toEqual({ p: BigInt(relay.p), g: BigInt(relay.g) });
		expect(EXPONENT_GROUP).toEqual({ p: BigInt(exponent.p), g: BigInt(exponent.g) });
		for (const [group, bits] of [[RELAY_GROUP, 52], [EXPONENT_GROUP, 34]] as const) {
			const half = (group.p - 1n) / 2n;
			expect(group.p.toString(2)).toHaveLength(bits);
			expect([isProbablePrime(group.p), isProbablePrime(half)]).toEqual([true, true]);
			expect(modPow(group.g, half, group.p)).toBe(group.p - 1n); // so g is a primitive root
		}

		const first = await createRelayGame({ state: fixed });
		expect(Object.keys(first.oracles)).toEqual(['info', 'send_shares', 'decrypt', 'encrypt', 'send_to_bob']);
		expect(await methods(first).info()).toEqual({ p: relay.p, g: relay.g, A: relay.A, B: relay.B });
		expect(Object.keys(await methods(first).send(M1, M2))).toEqual(['iv', 'ciphertext']);
		const second = createExponentGame({ a: BigInt(exponent.a) });
		expect(Object.keys(second.oracles)).toEqual(['info']);
		expect(await second.oracles.info!([])).toEqual({ p: exponent.p, g: exponent.g, A: exponent.A });
	});

	it('agrees with GMP, OpenSSL, RFC 5114 and the NIST vector', async () => {
		const { xA, xB, yA, yB, Z, ...group } = published.rfc5114_a1;
		const vector = diffieHellman(big(group.p), big(group.g), big(xA), big(xB));
		expect([vector.A, vector.B, vector.sharedFromAlice, vector.sharedFromBob]).toEqual([yA, yB, Z, Z].map(big));

		const nist = published.nist_aes256_gcm;
		const key = await crypto.subtle.importKey('raw', hex(nist.key), 'AES-GCM', false, ['encrypt']);
		const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: hex(nist.iv) }, key, hex(nist.plaintext));
		expect(new Uint8Array(data)).toEqual(hex(nist.ciphertext_and_tag));

		const page = mitm(p, g, fixed.a, fixed.b, BigInt(relay.m1), BigInt(relay.m2));
		expect([page.A, page.B, page.M1, page.M2]).toEqual([A, B, M1, M2]);
		expect(page.aliceKey).toBe(BigInt(relay.alice_and_mallory.shared_value));
		expect(page.bobKey).toBe(BigInt(relay.mallory_and_bob.shared_value));

		// decrypt() opens what OpenSSL sealed, and only with the right shared value.
		const oracle = methods(await createRelayGame({ state: fixed }));
		const sessions = [relay.alice_and_mallory, relay.mallory_and_bob, relay.alice_and_bob_without_mallory, relay.short_shared_value];
		for (const { shared_value, iv, ciphertext } of sessions) {
			const sealed = { iv: hex(iv), ciphertext: hex(ciphertext) };
			expect(await oracle.decrypt(BigInt(shared_value), sealed)).toEqual(right);
			expect(await oracle.decrypt(BigInt(shared_value + 1), sealed)).toEqual(new Uint8Array(0));
		}

		// The page builds the same transcript that OpenSSL signed.
		const { public_key_spki, signature, transcript, accepts_A, accepts_M2 } = relay.signed_check;
		expect(new TextDecoder().decode(transcriptBytes('Alice', A, B))).toBe(transcript);
		const curve = { name: 'ECDSA', namedCurve: 'P-256' };
		const signer = await crypto.subtle.importKey('spki', hex(public_key_spki), curve, false, ['verify']);
		const verify = (own: bigint): Promise<boolean> =>
			crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, signer, hex(signature), transcriptBytes('Alice', own, B));
		expect([await verify(A), await verify(M2)]).toEqual([accepts_A, accepts_M2]);

		expect(modPow(2n, BigInt(exponent.a), BigInt(exponent.p))).toBe(BigInt(exponent.A));
		const { p: small, g: root, A: share, a } = exponent.page_example;
		expect(babyStepGiantStep(BigInt(root), BigInt(share), BigInt(small), BigInt(small - 1)).x).toBe(BigInt(a));
	});

	it('relay is won with two shares of your own, and never with the real shares', async () => {
		for (let trial = 0; trial < 5; trial += 1) {
			const game = await createRelayGame();
			expect(await game.finish(game.parseResult(await attack(game))))
				.toMatchObject({ won: true, title: 'You read the message and Bob noticed nothing' });
			const control = await createRelayGame();
			const lost = await control.finish(control.parseResult(await attack(control, true)));
			expect(lost).toMatchObject({ won: false, title: 'This is not the message Alice wrote' });
			expect(lost.detail).toContain('only Alice and Bob can compute the key');
		}
	});

	it('relay with a shortcut fails: the ciphertext, one replaced share, or one key for both sides', async () => {
		const play = async (choose: (facts: { A: bigint; B: bigint }) => [bigint, bigint], keys: 'mine' | 'none') => {
			const game = await createRelayGame();
			const oracle = methods(game);
			const facts = await oracle.info();
			const [a, b] = [BigInt(facts.A), BigInt(facts.B)];
			const sealed = await oracle.send(...choose({ A: a, B: b }));
			const answer = keys === 'mine' ? await oracle.decrypt(a, sealed) : sealed.ciphertext;
			const opened = await oracle.toBob(sealed);
			return { opened, ...await game.finish(answer) };
		};
		// The starter: Bob opens the message, but the program has only the ciphertext.
		expect(await play(({ A: a, B: b }) => [b, a], 'none'))
			.toMatchObject({ opened: true, won: false, title: 'This is not the message Alice wrote' });
		// Only Alice gets my share (exponent 1). I read her message, but Bob cannot open it.
		expect(await play(({ A: a }) => [g, a], 'mine'))
			.toMatchObject({ opened: false, won: false, title: 'Bob did not get the message' });
		// B^2 and A^2 give both sides the same new key. Bob opens the message, and I cannot.
		expect(await play(({ A: a, B: b }) => [modPow(b, 2n, p), modPow(a, 2n, p)], 'mine'))
			.toMatchObject({ opened: true, won: false, title: 'This is not the message Alice wrote' });
	});

	it('exponent is won by the baby-step giant-step code of the page, and not without the giant steps', async () => {
		for (let trial = 0; trial < 2; trial += 1) {
			const game = createExponentGame();
			const facts = await game.oracles.info!([]) as unknown as { p: number; g: number; A: number };
			const [prime, root, share] = [facts.p, facts.g, facts.A].map(BigInt) as [bigint, bigint, bigint];
			const { x, steps } = babyStepGiantStep(root, share, prime, prime - 1n);
			expect(steps).toBeLessThanOrEqual(2 ** 18);
			expect(await game.finish(game.parseResult(toExponentBytes(x!))))
				.toMatchObject({ won: true, title: 'You found Alice’s exponent' });
		}
		// The control keeps only the baby step j of a = i * m + j, with m = 131072.
		const a = BigInt(exponent.a);
		const control = createExponentGame({ a });
		expect(await control.finish(toExponentBytes(a % 131_072n)))
			.toMatchObject({ won: false, title: 'This is not Alice’s exponent' });
		// The bigger group of Part 2 stops the same code.
		const real = presetById('real');
		expect(babyStepGiantStep(real.g, 4n, real.p, real.p - 1n)).toMatchObject({ x: null, steps: 0 });
	});

	it('makes new exponents, a new message and a new signing key for every game', async () => {
		const states = [await newRelayState(), await newRelayState()];
		expect(new Set(states.flatMap(({ a, b, message }) => [a, b, message])).size).toBe(6);
		expect(states[0]!.alice.publicKey).not.toBe(states[1]!.alice.publicKey);
		for (const { message } of states) {
			expect(message).toMatch(/^Pay Bob \$100, reference [0-9a-f]{16}$/);
			expect(utf8(message)).toHaveLength(MESSAGE_BYTES);
		}
		// Games that get no fixed values make their own.
		const relays = await Promise.all([1, 2].map(async () => methods(await createRelayGame()).info()));
		expect(relays[0]!.A).not.toBe(relays[1]!.A);
		expect(relays[0]!.B).not.toBe(relays[1]!.B);
		const facts = await Promise.all([1, 2].map(async () => createExponentGame().oracles.info!([])));
		expect(facts[0]).not.toEqual(facts[1]);
	});

	it('draws every exponent from 1 to p - 2 with the same chance', () => {
		const small = Array.from({ length: 4000 }, () => randomExponent(7n));
		expect([...new Set(small)].sort()).toEqual([1n, 2n, 3n, 4n, 5n]);
		for (const value of [1n, 2n, 3n, 4n, 5n]) {
			// 800 are expected. The standard deviation is about 25, so 200 is 8 of them.
			expect(Math.abs(small.filter((entry) => entry === value).length - 800)).toBeLessThan(200);
		}
		const wide = Array.from({ length: 200 }, () => randomExponent(p));
		expect(wide.every((value) => value >= 1n && value <= p - 2n)).toBe(true);
		expect(wide.some((value) => value > p / 2n)).toBe(true);
	});

	it('relay needs the message, a text that Bob opens and a refused signature, each on its own', async () => {
		const all: RelayEvaluation = { messageRead: true, bobAccepted: true, signatureCheckRefuses: true, won: true };
		expect(await evaluateRelay(right, fixed, good)).toEqual(all);

		const wrong = utf8(relay.message);
		wrong[39]! ^= 1;
		for (const answer of [wrong, new Uint8Array(0), utf8(`${relay.message} `), right.slice(0, 39)]) {
			expect(await evaluateRelay(answer, fixed, good)).toEqual({ ...all, messageRead: false, won: false });
		}
		for (const bobReads of [undefined, null, '', `${relay.message}!`]) {
			expect(await evaluateRelay(right, fixed, { ...good, bobReads })).toEqual({ ...all, bobAccepted: false, won: false });
		}
		// The signed-share check accepts the real share A and refuses every other share.
		expect(await evaluateRelay(right, fixed, { ...good, toBob: A }))
			.toEqual({ ...all, signatureCheckRefuses: false, won: false });
		expect(await evaluateRelay(right, fixed, { ...good, toAlice: B })).toEqual(all);
		expect(await evaluateRelay(right, fixed, null))
			.toEqual({ messageRead: true, bobAccepted: false, signatureCheckRefuses: false, won: false });
	});

	it('Alice and Bob compute their keys from the share that each of them received', async () => {
		const open = async (shared: number, sealed: { ivHex: string; ctHex: string }): Promise<string | null> =>
			decryptMessage(await sessionKeyFromSecret(BigInt(shared)), sealed);
		expect(await open(relay.alice_and_mallory.shared_value, await aliceSeals(fixed, M1))).toBe(relay.message);
		expect(await open(relay.alice_and_bob_without_mallory.shared_value, await aliceSeals(fixed, B))).toBe(relay.message);
		const { iv, ciphertext } = relay.mallory_and_bob;
		expect(await bobOpens(fixed, M2, { ivHex: iv, ctHex: ciphertext })).toBe(relay.message);
		expect(await bobOpens(fixed, A, { ivHex: iv, ctHex: ciphertext })).toBeNull();
	});

	it('exponent needs the number that Alice chose, not only a number that gives A', async () => {
		const a = BigInt(exponent.a);
		expect(evaluateExponent(hex(exponent.answer), a)).toEqual({ x: a, opensExchange: true, won: true });
		const other = BigInt(exponent.same_share_from);
		expect(evaluateExponent(toExponentBytes(other), a)).toEqual({ x: other, opensExchange: true, won: false });
		expect(evaluateExponent(new Uint8Array(5), a)).toEqual({ x: 0n, opensExchange: false, won: false });
		// The first byte is the highest one.
		expect(evaluateExponent(hex(exponent.answer).reverse(), a).won).toBe(false);
	});

	it('names the first thing that went wrong in plain words', async () => {
		const explain = async (answer: Uint8Array, delivery: Delivery | null): Promise<string> => {
			const { title, detail } = explainRelay(await evaluateRelay(answer, fixed, delivery), answer, fixed, delivery);
			return `${title}: ${detail}`;
		};
		expect(await explain(right, null)).toMatch(/^Alice and Bob got no shares: Call oracle\.send_shares once/);
		expect(await explain(new Uint8Array(0), good)).toMatch(/^This is not the message .*returned no bytes/);
		expect(await explain(utf8('abc'), good)).toMatch(/returned 3 bytes, and they differ from her text\.$/);
		expect(await explain(utf8('a'), good)).toMatch(/returned 1 byte, and they differ from her text\.$/);
		expect(await explain(utf8('abc'), { ...good, toAlice: B, toBob: A })).toContain('You passed on the real shares');
		expect(await explain(right, { ...good, bobReads: undefined })).toMatch(/^Bob did not get the message: .*still waiting/);
		expect(await explain(right, { ...good, bobReads: null })).toContain('key does not open what you sent him');
		expect(await explain(right, { ...good, bobReads: 'Pay Mallory $9000' })).toContain('opened a different text');
		expect(await explain(right, { ...good, toBob: A })).toMatch(/^The signed-share check accepts this share/);
		expect(await explain(right, good)).toContain(`Alice wrote: “${relay.message}”`);

		const a = BigInt(exponent.a);
		const explainNumber = (x: bigint): string => {
			const { title, detail } = explainExponent(evaluateExponent(toExponentBytes(x), a), a);
			return `${title}: ${detail}`;
		};
		expect(explainNumber(a)).toContain(`a = ${a}, and 2^a mod p`);
		expect(Math.round(discreteLogCost(presetById('real').p).approxLog2Steps)).toBe(1024);
		expect(explainNumber(a)).toContain('about 2^1024 steps');
		expect(explainNumber(10n)).toContain(`2^x mod p is 1024. Alice sent A = ${exponent.A}`);
		expect(explainNumber(BigInt(exponent.same_share_from))).toContain('Take your number mod p − 1');
	});

	it('stops the game on wrong shares, wrong lengths, wrong types and a wrong number of arguments', async () => {
		const [low, high] = [2, relay.p - 2];
		for (const pair of [[low, high], [high, low]]) {
			const game = await createRelayGame({ state: fixed });
			await expect(game.oracles.send_shares!(pair)).resolves.toBeTruthy();
		}
		const { iv, ciphertext } = relay.alice_and_mallory;
		const [goodIv, goodText] = [hex(iv), hex(ciphertext)];
		const rows: [string, unknown, RegExp][] = [
			['info', null, /nothing between the parentheses/],
			['info', [1], /nothing between the parentheses/],
			['send_shares', 5, /exactly these 2 values/],
			['send_shares', [5, 6, 7], /exactly these 2 values/],
			...[0, 1, relay.p - 1, relay.p, -5, 2.5, '7', true, null, goodIv].flatMap((share): [string, unknown, RegExp][] => [
				['send_shares', [share, 5], /^to_alice must be a whole number from 2 to p − 2/],
				['send_shares', [5, share], /^to_bob must be a whole number from 2 to p − 2/],
			]),
			['decrypt', [0, goodIv, goodText], /^shared_value must be a whole number from 1 to p − 1/],
			['decrypt', [relay.p, goodIv, goodText], /^shared_value must be a whole number from 1 to p − 1/],
			['decrypt', [5, goodIv], /exactly these 3 values/],
			['decrypt', [5, goodIv.slice(1), goodText], /^iv must be 12 bytes, but it is 11 bytes/],
			['decrypt', [5, goodIv.slice(11), goodText], /^iv must be 12 bytes, but it is 1 byte\.$/],
			['decrypt', [5, goodIv, goodText.slice(0, 15)], /^ciphertext must be 16 to 1040 bytes/],
			['decrypt', [5, goodIv, new Uint8Array(1041)], /^ciphertext must be 16 to 1040 bytes/],
			['encrypt', [5], /exactly these 2 values/],
			['encrypt', [0, right], /^shared_value must be a whole number from 1 to p − 1, but it is the number 0\.$/],
			['encrypt', [relay.p, right], /^shared_value must be a whole number from 1 to p − 1/],
			['send_shares', [true, 5], /^to_alice must be a whole number from 2 to p − 2, but it is True\.$/],
			['send_shares', [5, [2, 3]], /^to_bob must be a whole number from 2 to p − 2, but it is a list of 2 values\.$/],
			['encrypt', [5, 'hello'], /^message must be 0 to 1024 bytes, but it is text/],
			['encrypt', [5, new Uint8Array(1025)], /^message must be 0 to 1024 bytes, but it is 1025 bytes/],
			['encrypt', [5, Uint8Array.of(0xff)], /not text/],
		];
		for (const [name, argument, says] of rows) {
			const game = await createRelayGame({ state: fixed });
			await expect(game.oracles[name]!(argument as WireValue), `${name} ${String(argument)}`).rejects.toThrow(says);
			await expect(game.oracles.info!([])).rejects.toThrow(/ended/);
			await expect(game.finish(right)).rejects.toThrow(/ended/);
		}
		const oracle = methods(await createRelayGame({ state: fixed }));
		for (const text of ['', 'é', '\ufeffx', 'x'.repeat(DATA_LIMIT)]) {
			const sealed = await oracle.encrypt(7n, utf8(text));
			expect(sealed.ciphertext).toHaveLength(utf8(text).length + 16); // every byte is sealed, and the tag has 16
			expect(await decryptMessage(await sessionKeyFromSecret(7n), {
				ivHex: toHex(sealed.iv), ctHex: toHex(sealed.ciphertext),
			})).toBe(text.replace('\ufeff', '')); // the page's TextDecoder drops one leading U+FEFF
		}
	});

	it('stops the game at a second delivery, at too many free calls and at an answer of a wrong type', async () => {
		const early = await createRelayGame({ state: fixed });
		await expect(early.oracles.send_to_bob!([new Uint8Array(12), new Uint8Array(16)])).rejects.toThrow(/Bob has no share yet/);

		const twice = await createRelayGame({ state: fixed });
		await methods(twice).send(M1, M2);
		await expect(methods(twice).send(M1, M2)).rejects.toThrow(/already have their shares/);

		const again = await createRelayGame({ state: fixed });
		const sealed = await methods(again).send(M1, M2);
		expect(await methods(again).toBob(sealed)).toBe(false);
		await expect(methods(again).toBob(sealed)).rejects.toThrow(/allows 2 oracle calls/);

		const busy = await createRelayGame({ state: fixed });
		for (let call = 0; call < FREE_LIMIT; call += 1) await busy.oracles.info!([]);
		await expect(busy.oracles.info!([])).rejects.toThrow(/at most 32 calls/);
		const reader = createExponentGame();
		for (let call = 0; call < INFO_LIMIT; call += 1) await reader.oracles.info!([]);
		await expect(reader.oracles.info!([])).rejects.toThrow(/at most 8 calls/);
		await expect(createExponentGame().oracles.info!([1])).rejects.toThrow(/nothing between the parentheses/);

		for (const wrong of ['text', 7, null, [1, 2], new Uint8Array(DATA_LIMIT + 1)]) {
			expect(() => early.parseResult(wrong)).toThrow(/must return the message as bytes \(at most 1024 bytes\)/);
		}
		expect(early.parseResult(new Uint8Array(DATA_LIMIT))).toHaveLength(DATA_LIMIT);
		for (const wrong of [exponent.a, 'text', null, new Uint8Array(4), new Uint8Array(6)]) {
			expect(() => reader.parseResult(wrong)).toThrow(/exactly 5 bytes.*a\.to_bytes\(5, "big"\)/);
		}
	});

	it('records what happened after the game', async () => {
		const game = await createRelayGame({ state: fixed });
		await methods(game).send(M1, M2);
		const { iv, ciphertext } = relay.mallory_and_bob;
		expect(await methods(game).toBob({ iv: hex(iv), ciphertext: hex(ciphertext) })).toBe(true);
		const outcome = await game.finish(right);
		expect(outcome.won).toBe(true);
		expect(outcome.record).toEqual({
			exercise: 'relay',
			alice_wrote: relay.message,
			returned_hex: toHex(right),
			share_of_alice: relay.A,
			share_of_bob: relay.B,
			share_given_to_alice: relay.M1,
			share_given_to_bob: relay.M2,
			bob_read: relay.message,
			message_read: true,
			bob_accepted: true,
			signature_check_refuses: true,
		});
		const second = createExponentGame({ a: BigInt(exponent.a) });
		expect((await second.finish(hex(exponent.answer))).record).toEqual({
			exercise: 'exponent',
			A: exponent.A,
			exponent_of_alice: exponent.a,
			returned_number: exponent.a,
			gives_A: true,
			is_exponent_of_alice: true,
		});
	});

	it('takes the same decision as the relay exhibit of the page', async () => {
		// Part 3 seals toward Bob with encryptMessage under mitm().bobKey. The game accepts exactly that.
		const page = mitm(p, g, fixed.a, fixed.b, BigInt(relay.m1), BigInt(relay.m2));
		const sealed = await encryptMessage(await sessionKeyFromSecret(page.malloryKeyWithBob), relay.message);
		expect(await bobOpens(fixed, page.M2, sealed)).toBe(relay.message);
		expect(await bobOpens(fixed, page.M2, await aliceSeals(fixed, page.M1))).toBeNull();
	});
});
