# crypto-lab-diffie-hellman-mitm

## What It Is

An interactive lesson on the **Diffie–Hellman key exchange** and the **man-in-the-middle attack** that breaks it when it is left unauthenticated. Diffie–Hellman solves a single problem: two parties who have never met agree on a shared secret over a channel anyone can read. The direct passive problem is **Computational Diffie–Hellman (CDH)**—computing `g^(ab)` from `g^a` and `g^b`; solving either **discrete logarithm** is one sufficient route, not a known equivalence in general. Its security model is precise and narrow: bare DH provides **no authentication**, so an active attacker who can modify messages can run two separate exchanges and sit in the middle. Every number in the demo is real, hand-rolled BigInt modular arithmetic (no faked math), and the discrete-log break and one-way ECDSA signed-share check both actually run in your browser. The latter assumes Bob already has Alice's authentic verification key and is not a complete mutually authenticated AKE. The toy primes exist only so the attack is fast enough to watch; this is a teaching tool, not a library.

## When to Use It

- **Teaching why "secure key exchange" needs authentication** — the demo shows the math is fine and the *protocol* is what fails, which is the point students most often miss.
- **Explaining the passive-vs-active attacker distinction** — run the discrete-log break (one passive attack route, defeated at real sizes) right next to the MITM (active, defeated by a complete authenticated key-exchange protocol) to make the contrast concrete.
- **Briefing engineers before they touch a handshake** — make it visceral that raw, unauthenticated (EC)DH must be wrapped in signatures, certificates, or a PAKE.
- **Showing the cost curve of discrete log** — the break runs in milliseconds on the 5-, 12- and 20-bit presets and is left disabled on the real 2048-bit group, illustrating why bigger parameters stop the eavesdropper but never the man in the middle. The page is explicit that √p is the cost of *baby-step giant-step specifically*: real finite-field DH is bounded by the sub-exponential number field sieve (≈ L_p[1/3]), which is why a 2048-bit group rates ~112-bit security and why Logjam's per-prime precomputation worked.
- **Do NOT use it as a crypto library** — the primes are deliberately tiny and breakable, and rolling your own key exchange is exactly the mistake the lesson warns against. In production use a vetted implementation of an authenticated protocol (TLS 1.3, the Signal protocol, SSH, Noise).

## Live Demo

**[systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/)**

The page is one scrollable lesson in five parts. You can run a Diffie–Hellman exchange on four parameter sets (`p = 23` up to the historically standardized 2048-bit RFC 3526 group 14 reference), press **Break it** to recover Alice's secret exponent with a baby-step giant-step discrete-log attack, switch on **Mallory** to watch an active man-in-the-middle give Alice and Bob two different keys, and run a **real WebCrypto ECDSA** one-way signed-share check that catches the demonstrated tamper and fails closed. The relay derives an AES key with a deliberately demo-only `SHA-256(minimal-big-endian(shared value))` shortcut; production protocols validate the group/share and use a standardized transcript- and context-bound KDF. Controls: parameter preset, the private exponents `a` and `b`, Mallory's two exponents `m₁`/`m₂`, and honest-vs-tampered signed-delivery buttons.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-diffie-hellman-mitm
cd crypto-lab-diffie-hellman-mitm
npm install
npm run dev
```

No environment variables, no API keys, no backend — everything runs client-side in the browser. `npm run build` type-checks and produces the static `dist/`; `npm test` runs the engine unit tests; `npm run verify` does both.

## Part of the Crypto-Lab Suite

> One of the live browser demos at
> [systemslibrarian.github.io/crypto-lab](https://systemslibrarian.github.io/crypto-lab/)
> — spanning Atbash (600 BCE) through NIST FIPS 203/204/205 (2024).

---

*"Whether you eat or drink, or whatever you do, do all to the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

- **Original key-exchange construction.** W. Diffie, M. Hellman. New directions in cryptography. IEEE Transactions on Information Theory, 1976, pp. 644-654. [doi:10.1109/tit.1976.1055638](https://doi.org/10.1109/tit.1976.1055638). The original journal paper introducing the public-key agreement construction.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
