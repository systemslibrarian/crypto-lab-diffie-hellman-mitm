# crypto-lab-diffie-hellman-mitm

## What It Is

An interactive lesson on the **Diffie–Hellman key exchange** and the **man-in-the-middle attack** that breaks it when it is left unauthenticated. Diffie–Hellman solves a single problem: two parties who have never met agree on a shared secret over a channel anyone can read. The direct passive problem is **Computational Diffie–Hellman (CDH)**—computing `g^(ab)` from `g^a` and `g^b`; solving either **discrete logarithm** is one sufficient route, not a known equivalence in general. Its security model is precise and narrow: bare DH provides **no authentication**, so an active attacker who can modify messages can run two separate exchanges and sit in the middle. Every number in the demo is real, hand-rolled BigInt modular arithmetic (no faked math), and the discrete-log break and one-way ECDSA signed-share check both actually run in your browser. The latter assumes Bob already has Alice's authentic verification key and is not a complete mutually authenticated AKE. The toy primes exist only so the attack is fast enough to watch; this is a teaching tool, not a library.

At the end of the page, the [Challenge](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/#challenge) lets students write both attacks themselves in Python and measure how often they work.

## When to Use It

- **Teaching why "secure key exchange" needs authentication** — the demo shows the math is fine and the *protocol* is what fails, which is the point students most often miss.
- **Explaining the passive-vs-active attacker distinction** — run the discrete-log break (one passive attack route, defeated at real sizes) right next to the MITM (active, defeated by a complete authenticated key-exchange protocol) to make the contrast concrete.
- **Briefing engineers before they touch a handshake** — make it visceral that raw, unauthenticated (EC)DH must be wrapped in signatures, certificates, or a PAKE.
- **Showing the cost curve of discrete log** — the break runs in milliseconds on the 5-, 12- and 20-bit presets and is left disabled on the real 2048-bit group, illustrating why bigger parameters stop the eavesdropper but never the man in the middle. The page is explicit that √p is the cost of *baby-step giant-step specifically*: real finite-field DH is bounded by the sub-exponential number field sieve (≈ L_p[1/3]), which is why a 2048-bit group rates ~112-bit security and why Logjam's per-prime precomputation worked.
- **Do NOT use it as a crypto library** — the primes are deliberately tiny and breakable, and rolling your own key exchange is exactly the mistake the lesson warns against. In production use a vetted implementation of an authenticated protocol (TLS 1.3, the Signal protocol, SSH, Noise).

## Live Demo

**[systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)**

The page is one scrollable lesson in five parts. You can run a Diffie–Hellman exchange on four parameter sets (`p = 23` up to the historically standardized 2048-bit RFC 3526 group 14 reference), press **Break it** to recover Alice's secret exponent with a baby-step giant-step discrete-log attack, switch on **Mallory** to watch an active man-in-the-middle give Alice and Bob two different keys, and run a **real WebCrypto ECDSA** one-way signed-share check that catches the demonstrated tamper and fails closed. The relay derives an AES key with a deliberately demo-only `SHA-256(minimal-big-endian(shared value))` shortcut; production protocols validate the group/share and use a standardized transcript- and context-bound KDF. Controls: parameter preset, the private exponents `a` and `b`, Mallory's two exponents `m₁`/`m₂`, and honest-vs-tampered signed-delivery buttons. After the five parts, the **Challenge** panel runs Python that you write: relay a message as Mallory, then recover an exponent as Eve.

## Challenge: Write Both Attacks in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/#challenge) lets students write and run Python in the page. It has two exercises at intermediate level. Alice and Bob exist only inside the page, and nothing goes over a network.

**1. Read Alice's message and pass it on (active attacker).** The program is Mallory from Part 3.

- **What the program receives:** `p`, `g`, `A` and `B`, and Alice's sealed message after it has given a share to each side. Two free methods encrypt and decrypt with the key that belongs to a given shared value.
- **What it must return:** Alice's message, as bytes.
- **How a game is won:** the program returns exactly the message Alice wrote, Bob opens the same text with his own key, and the signed-share check of Part 4 refuses the share that Bob got. The last rule shows that the same relay fails when Alice signs.

The prime has 52 bits. Each side takes one share per game, and Bob takes one message.

**2. Find Alice's secret exponent (passive attacker).** The program is Eve from Part 2.

- **What the program receives:** `p`, `g` and `A`.
- **What it must return:** the exponent `a`, as exactly 5 bytes with the highest byte first.
- **How a game is won:** the number is the exponent that Alice chose.

The prime has 34 bits. That is too many for a loop over all exponents in the 4 seconds of a game, and few enough for baby-step giant-step.

Every game makes new exponents, and the first exercise also a new message with 64 random bits. The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win.

| Program | Exercise 1 | Exercise 2 |
| --- | --- | --- |
| Worked solution | wins every game | wins every game |
| Starter | wins none | wins 1 in about 17 billion games |
| Solution without its key idea | passes the real shares on: wins none | leaves the giant steps out of the answer: wins 1 in about 131,000 games |

The results are about these two small groups, not about a real protocol. The shares, keys, AES-GCM and the signed-share check come from `src/engine.ts`, the same code that the exhibits use. The rules of the games are in `src/challenge/dh-attacks.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `diffie-hellman-mitm-python-kit.zip`, which plays the same games on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-diffie-hellman-mitm
cd crypto-lab-diffie-hellman-mitm
npm install
npm run dev
```

No environment variables, no API keys, no backend — everything runs client-side in the browser. `npm run build` type-checks and produces the static `dist/`; `npm test` runs the unit tests and the tests of the Python kit; `npm run verify` does both.

## Build & Verify

| Command | What it checks |
| --- | --- |
| `npm run build` | the reading list, the types and the production build |
| `npm run test:unit` | 21 tests of the engine and 15 tests of the Challenge games |
| `npm run test:python` | 15 tests of the Python kit (needs `python3`, 3.10 or newer) |
| `npm run test:challenge-mutations` | puts 61 deliberate mistakes into the rules of the games, one at a time, and requires a named test to fail for each |
| `npm run test:a11y` | the browser tests, with accessibility checks and complete Challenge runs |

`npm test` runs the unit tests and the kit tests together. The expected values in `python/fixtures/dh-attacks.json` were computed with GMP and OpenSSL or come from RFC 5114 and a NIST test file. They do not come from the code of this lab.

## Part of the Crypto-Lab Suite

> One of the live browser demos at
> [systemslibrarian.github.io/crypto-lab](https://systemslibrarian.github.io/crypto-lab/)
> — spanning Atbash (600 BCE) through NIST FIPS 203/204/205 (2024).

---

*"Whether you eat or drink, or whatever you do, do all to the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original key-exchange construction.** W. Diffie, M. Hellman. New directions in cryptography. IEEE Transactions on Information Theory, 1976, pp. 644-654. [doi:10.1109/tit.1976.1055638](https://doi.org/10.1109/tit.1976.1055638). The original journal paper introducing the public-key agreement construction.
- **Signed Diffie-Hellman against the man in the middle.** W. Diffie, P. C. van Oorschot, M. J. Wiener. Authentication and authenticated key exchanges. Designs, Codes and Cryptography 2(2), 1992, pp. 107-125. [doi:10.1007/bf00124891](https://doi.org/10.1007/bf00124891). Presents the Station-to-Station protocol, in which each side signs both Diffie-Hellman shares of the exchange, so a share swapped in transit, as Mallory swaps them in Part 3 and in the first exercise of the Challenge, no longer verifies: the idea behind the signed-share check of Part 4.
- **Unknown key-share attacks on signed Diffie-Hellman.** S. Blake-Wilson, A. Menezes. Unknown key-share attacks on the station-to-station (STS) protocol. Public Key Cryptography (PKC), 1999, pp. 154-170. [doi:10.1007/3-540-49162-7_12](https://doi.org/10.1007/3-540-49162-7_12). Attacks the signed Station-to-Station protocol itself: a party can end up with a key that it believes it shares with one peer while it is shared with another, the identity-misbinding problem named in the glossary, which is why the transcript signed in Part 4 binds Alice's identity as well as both shares.
- **Complete authenticated Diffie-Hellman (SIGMA).** H. Krawczyk. SIGMA: The 'SIGn-and-MAc' approach to authenticated Diffie-Hellman and its use in the IKE protocols. Advances in Cryptology (CRYPTO 2003), 2003, pp. 400-425. [doi:10.1007/978-3-540-45146-4_24](https://doi.org/10.1007/978-3-540-45146-4_24). Builds authenticated Diffie-Hellman from signatures over the shares plus a MAC under a key derived from the exchange, and studies its use in the IKE protocols: the complete protocol that the one-way check of Part 4 stops short of, as the page's note on SIGMA says.
- **Square-root lower bound for generic discrete-log attacks.** V. Shoup. Lower bounds for discrete logarithms and related problems. Advances in Cryptology (EUROCRYPT '97), 1997, pp. 256-266. [doi:10.1007/3-540-69053-0_18](https://doi.org/10.1007/3-540-69053-0_18). Proves that generic algorithms, which use only the group operations, need about the square root of the largest prime factor of the group order to compute a discrete logarithm. Baby-step giant-step, the break of Part 2 and of the second exercise of the Challenge, is such a generic algorithm, so when the group order has a large prime factor, only an attack that uses the structure of Z_p*, such as the number field sieve, does much better.
- **Logjam: number field sieve against shared primes.** D. Adrian, K. Bhargavan, Z. Durumeric, P. Gaudry, M. Green, J. A. Halderman, N. Heninger, D. Springall, E. Thomé, L. Valenta, B. VanderSloot, E. Wustrow, S. Zanella-Béguelin, P. Zimmermann. Imperfect forward secrecy: How Diffie-Hellman fails in practice. ACM Conference on Computer and Communications Security (CCS), 2015, pp. 5-17. [doi:10.1145/2810103.2813707](https://doi.org/10.1145/2810103.2813707). Presents Logjam, in which a man in the middle downgrades TLS connections to export-grade Diffie-Hellman, and implements the number field sieve so that after a week-long precomputation for one 512-bit group each discrete log in it takes about a minute: the per-prime precomputation that Part 2 sets against the square-root cost of baby-step giant-step.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [X3DH Wire](https://systemslibrarian.github.io/crypto-lab-x3dh-wire/)
- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [OPAQUE Gate](https://systemslibrarian.github.io/crypto-lab-opaque-gate/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
