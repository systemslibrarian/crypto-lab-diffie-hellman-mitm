"""The DH MITM games: two attacks on a small Diffie-Hellman exchange.

In "relay" you are Mallory, the active attacker. Alice and Bob send their shares A and B, and both
reach you first. You decide which share each side receives. Read the message that Alice seals, and
pass it on so that Bob can open it.

In "exponent" you are Eve, the passive attacker. You see p, g and A, and you look for the secret
exponent a.

This file is a separate Python version of the steps on the page. It uses only the Python standard
library. AES-GCM is in labkit/aes_gcm.py.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

from labkit import aes_gcm

EXERCISES = ("relay", "exponent")

# The largest safe primes below 2^52 and 2^34 for which 2 is a primitive root.
RELAY_P, RELAY_G = 4_503_599_627_367_563, 2
EXPONENT_P, EXPONENT_G = 17_179_867_547, 2

SHARE_CALLS = 1
BOB_CALLS = 1
FREE_LIMIT = 32
INFO_LIMIT = 8
DATA_LIMIT = 1024
EXPONENT_BYTES = 5
SAFE_NUMBER = 2**53 - 1

State = namedtuple("State", "a b message signing_key")
Result = namedtuple("Result", "won title detail")


def new_state():
    """New exponents, a message that nobody can guess (64 random bits) and a new signing key."""
    return State(
        random_exponent(RELAY_P),
        random_exponent(RELAY_P),
        f"Pay Bob $100, reference {secrets.token_hex(8)}",
        secrets.token_bytes(32),
    )


def random_exponent(p):
    """A secret exponent from 1 to p - 2. Every value is equally likely."""
    return 1 + secrets.randbelow(p - 2)


def session_key(shared_value):
    """The page's demo-only key: SHA-256 of the shared value, written with as few bytes as possible."""
    size = max(1, (shared_value.bit_length() + 7) // 8)
    return hashlib.sha256(shared_value.to_bytes(size, "big")).digest()


def seal(shared_value, text):
    iv = secrets.token_bytes(12)
    return {"iv": iv, "ciphertext": aes_gcm.encrypt(session_key(shared_value), iv, text)}


def open_sealed(shared_value, iv, ciphertext):
    """The text as the page reads it, or None when the key does not open the ciphertext."""
    data = aes_gcm.decrypt(session_key(shared_value), iv, ciphertext)
    return None if data is None else data.decode("utf-8", "replace").removeprefix("\ufeff").encode("utf-8")


def transcript(own_share, other_share):
    """The bytes that Alice signs in Part 4 of the page: her name, her share and Bob's share."""
    return f"DH-MITM/v1\nsigner=Alice\nself=0x{own_share:x}\npeer=0x{other_share:x}".encode()


def signature_check_accepts(state, delivered_share):
    """Would Bob accept this share if Alice signed the two real shares?

    The page uses a real ECDSA signature. The Python standard library has none, so this kit uses an
    HMAC with a key that only Alice and Bob know. Both answer the same question in this game: is the
    share that Bob received the share that Alice confirmed?
    """
    share_a, share_b = pow(RELAY_G, state.a, RELAY_P), pow(RELAY_G, state.b, RELAY_P)
    made_by_alice = hmac.new(state.signing_key, transcript(share_a, share_b), hashlib.sha256).digest()
    checked_by_bob = hmac.new(state.signing_key, transcript(delivered_share, share_b), hashlib.sha256).digest()
    return hmac.compare_digest(made_by_alice, checked_by_bob)


def judge_relay(answer, state, shares, bob_reads):
    """Check each part of the win rule and name the first one that failed.

    bob_reads is False when Bob got no message, and None when his key did not open it.
    """
    if shares is None:
        return Result(False, "Alice and Bob got no shares", "call oracle.send_shares once in every game")
    message = state.message.encode("utf-8")
    if answer != message:
        detail = f"your program returned {_byte_count(len(answer))}, and they differ from her text"
        if not answer:
            detail = 'your program returned no bytes; oracle.decrypt gives b"" when the key does not open the message'
        share_a, share_b = pow(RELAY_G, state.a, RELAY_P), pow(RELAY_G, state.b, RELAY_P)
        if shares == (share_b, share_a):
            detail += "; you passed on the real shares, so only Alice and Bob can compute the key"
        return Result(False, "This is not the message Alice wrote", detail)
    if bob_reads != message:
        detail = "you read it, but Bob opened a different text"
        if bob_reads is False:
            detail = "you read it, but Bob is still waiting; call oracle.send_to_bob once in every game"
        elif bob_reads is None:
            detail = "you read it, but Bob's key does not open what you sent him"
        return Result(False, "Bob did not get the message", detail)
    if signature_check_accepts(state, shares[1]):
        return Result(False, "The signed-share check accepts this share", "you gave Bob the real share of Alice, and a win needs a relay that the signed-share check stops")
    return Result(True, "You read the message and Bob noticed nothing", f'Alice wrote "{state.message}"; the signed-share check would refuse the share that you gave Bob')


def judge_exponent(answer, a):
    x = int.from_bytes(answer, "big")
    if x == a:
        return Result(True, "You found Alice's exponent", f"a = {a}")
    share_a, own = pow(EXPONENT_G, a, EXPONENT_P), pow(EXPONENT_G, x, EXPONENT_P)
    detail = f"your number is {x}, and {EXPONENT_G}^{x} mod p is {own}, but Alice sent A = {share_a}"
    if own == share_a:
        detail = f"your number {x} gives A, but Alice chose a number from 1 to p - 2; take your number mod p - 1"
    return Result(False, "This is not Alice's exponent", detail)


def _byte_count(count):
    return f"{count} byte" if count == 1 else f"{count} bytes"


def _describe(value):
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _byte_count(len(bytes(value)))
    if isinstance(value, (int, float)):
        return f"the number {value}"
    if isinstance(value, (list, tuple)):
        return f"a list of {len(value)} values"
    names = {str: "text (str)", dict: "a dictionary", type(None): "None"}
    return names.get(type(value), f"of type {type(value).__name__}")


def _read_arguments(values, method, names):
    """One list counts as the arguments themselves, as on the page."""
    if len(values) == 1 and isinstance(values[0], (list, tuple)):
        values = values[0]
    if len(values) == len(names):
        return list(values)
    if not names:
        raise TypeError(f"call oracle.{method}() with nothing between the parentheses")
    raise TypeError(f"call oracle.{method}({', '.join(names)}) with exactly these {len(names)} values")


def _read_number(value, name, low):
    """A whole number from low to p - low."""
    if isinstance(value, float) and value.is_integer() and abs(value) <= SAFE_NUMBER:
        value = int(value)
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= RELAY_P - low:
        return value
    raise ValueError(f"{name} must be a whole number from {low} to p - {low}, but it is {_describe(value)}")


def _read_data(value, name, least, most):
    if isinstance(value, (bytes, bytearray, memoryview)) and least <= len(bytes(value)) <= most:
        return bytes(value)
    size = str(least) if least == most else f"{least} to {most}"
    raise ValueError(f"{name} must be {size} bytes, but it is {_describe(value)}")


def _read_sealed(iv, ciphertext):
    return _read_data(iv, "iv", 12, 12), _read_data(ciphertext, "ciphertext", 16, DATA_LIMIT + 16)


class RelayGame:
    """One fresh game against Alice and Bob. Your program receives this object as `oracle`."""

    def __init__(self, state=None):
        self._state = state or new_state()
        self._shares = None
        self._bob_reads = False
        self._free_calls = self._counted_calls = 0

    def _count_free_call(self):
        self._free_calls += 1
        if self._free_calls > FREE_LIMIT:
            raise RuntimeError(f"this game allows at most {FREE_LIMIT} free calls")

    def _count_call(self):
        self._counted_calls += 1
        if self._counted_calls > SHARE_CALLS + BOB_CALLS:
            raise RuntimeError(f"over budget: this game allows {SHARE_CALLS} call to send_shares and {BOB_CALLS} call to send_to_bob")

    def info(self, *values):
        """The public values: p, g, the share A from Alice and the share B from Bob."""
        self._count_free_call()
        _read_arguments(values, "info", ())
        share_a, share_b = pow(RELAY_G, self._state.a, RELAY_P), pow(RELAY_G, self._state.b, RELAY_P)
        return {"p": RELAY_P, "g": RELAY_G, "A": share_a, "B": share_b}

    def send_shares(self, *values):
        """send_shares(to_alice, to_bob), once per game. Alice answers with her sealed message."""
        self._count_call()
        if self._shares is not None:
            raise RuntimeError("Alice and Bob already have their shares; call oracle.send_shares once per game")
        to_alice, to_bob = _read_arguments(values, "send_shares", ("to_alice", "to_bob"))
        self._shares = _read_number(to_alice, "to_alice", 2), _read_number(to_bob, "to_bob", 2)
        return seal(pow(self._shares[0], self._state.a, RELAY_P), self._state.message.encode("utf-8"))

    def decrypt(self, *values):
        """decrypt(shared_value, iv, ciphertext): the message, or b"" when the key does not open it."""
        self._count_free_call()
        shared_value, iv, ciphertext = _read_arguments(values, "decrypt", ("shared_value", "iv", "ciphertext"))
        shared_value = _read_number(shared_value, "shared_value", 1)
        return open_sealed(shared_value, *_read_sealed(iv, ciphertext)) or b""

    def encrypt(self, *values):
        """encrypt(shared_value, message): a dictionary with a new iv and the ciphertext."""
        self._count_free_call()
        shared_value, message = _read_arguments(values, "encrypt", ("shared_value", "message"))
        shared_value = _read_number(shared_value, "shared_value", 1)
        message = _read_data(message, "message", 0, DATA_LIMIT)
        try:
            message.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("message must be text as bytes, for example the value from oracle.decrypt") from None
        return seal(shared_value, message)

    def send_to_bob(self, *values):
        """send_to_bob(iv, ciphertext), once per game: True when Bob's key opened it, else False."""
        self._count_call()
        if self._shares is None:
            raise RuntimeError("Bob has no share yet; call oracle.send_shares before oracle.send_to_bob")
        if self._bob_reads is not False:
            raise RuntimeError("Bob already has a message; call oracle.send_to_bob once per game")
        iv, ciphertext = _read_sealed(*_read_arguments(values, "send_to_bob", ("iv", "ciphertext")))
        self._bob_reads = open_sealed(pow(self._shares[1], self._state.b, RELAY_P), iv, ciphertext)
        return self._bob_reads is not None

    def finish(self, answer):
        if not isinstance(answer, (bytes, bytearray, memoryview)) or len(bytes(answer)) > DATA_LIMIT:
            raise TypeError(f"recover(oracle) must return the message as bytes (at most {DATA_LIMIT} bytes), but it returned {_describe(answer)}. Return the value from oracle.decrypt without changing it.")
        return judge_relay(bytes(answer), self._state, self._shares, self._bob_reads)


class ExponentGame:
    """One fresh game with a new secret exponent. Your program receives this object as `oracle`."""

    def __init__(self, a=None):
        self._a = a or random_exponent(EXPONENT_P)
        self._calls = 0

    def info(self, *values):
        """The public values: p, g and the share A from Alice."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        _read_arguments(values, "info", ())
        return {"p": EXPONENT_P, "g": EXPONENT_G, "A": pow(EXPONENT_G, self._a, EXPONENT_P)}

    def finish(self, answer):
        if not isinstance(answer, (bytes, bytearray, memoryview)) or len(bytes(answer)) != EXPONENT_BYTES:
            raise TypeError(f'recover(oracle) must return the exponent as exactly {EXPONENT_BYTES} bytes, but it returned {_describe(answer)}. Write a.to_bytes({EXPONENT_BYTES}, "big").')
        return judge_exponent(bytes(answer), self._a)


def create_game(exercise):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    return RelayGame() if exercise == "relay" else ExponentGame()
