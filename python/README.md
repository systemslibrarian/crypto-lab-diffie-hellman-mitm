# DH MITM Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-diffie-hellman-mitm/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install, and no game uses a network.

## Start here

1. Open `starters/relay.py` and read it. It passes both shares on without changing them.
2. Run it. You cannot read what Alice writes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/relay.py
   ```

3. Change the program until it wins. Then do the same with `starters/exponent.py`.

On Windows, type `py` instead of `python3`.

## The exchange

Everybody knows the prime `p` and the number `g`. Alice chooses a secret exponent `a` and sends
`A = g^a mod p`. Bob chooses a secret exponent `b` and sends `B = g^b mod p`. `A` and `B` are called
shares. Each side raises the share it receives to its own exponent. The result is the shared value,
and it gives the key for the message. In Python, `pow(g, x, p)` computes `g^x mod p`.

## Exercise 1: `relay`

You are Mallory, the active attacker. Both shares reach you first, and you decide which share each
side receives. Alice then seals (encrypts) one message for Bob, and it also reaches you first. Your program must
return the text of this message, and Bob must still get it. The message is 40 bytes of plain text.

| Method | What it gives you |
| --- | --- |
| `oracle.info()` | a dictionary with the whole numbers `p`, `g`, `A` and `B` |
| `oracle.send_shares(to_alice, to_bob)` | Alice's sealed message: a dictionary with `iv` and `ciphertext` |
| `oracle.decrypt(shared_value, iv, ciphertext)` | the message, or `b""` when the key of this shared value does not open it |
| `oracle.encrypt(shared_value, message)` | a dictionary with a new `iv` and the `ciphertext`, sealed with the key of this shared value |
| `oracle.send_to_bob(iv, ciphertext)` | `True` when Bob's key opens the message, `False` when it does not |

A share is a whole number from 2 to p - 2. A shared value is a whole number from 1 to p - 1. An `iv`
has 12 bytes, and a message has at most 1024 bytes.

You win when all of these are true:

- your program returns exactly the message Alice wrote,
- Bob opens the same text with his own key,
- the signed-share check would refuse the share that you gave Bob. In that check, Alice signs the two
  real shares, and Bob stops when the share he received is not the one that Alice signed. It is not
  used while you play.

You can call `oracle.send_shares` once and `oracle.send_to_bob` once per game. The other methods are
free, up to 32 calls per game together.

## Exercise 2: `exponent`

You are Eve, the passive attacker. `oracle.info()` gives you `p`, `g` and `A`. Find the secret
exponent `a` and return it as exactly 5 bytes: `a.to_bytes(5, "big")`. You win when it is the number
that Alice chose. It lies between 1 and p - 2. You can call `oracle.info()` up to 8 times per game.

As on the page, your program may use 4 seconds for each game.

## Playing many games

Every game makes new secret values. `run_game.py` prints what happened in each game, then your success
rate with a 95% interval. Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. An error, a broken rule or
more than 4 seconds in one game ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the two programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: Alice, Bob and the rules of the games. The page uses a real ECDSA signature for the
  signed-share check. The Python standard library has none, so the kit uses an HMAC with a key that
  only Alice and Bob know. It gives the same decision in this game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: AES-GCM, small helper functions and the code that runs your program in its own process. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The cryptographic code here is slow, and the primes are far too small. It is made for these games only.
Real programs should use a maintained and reviewed library.
