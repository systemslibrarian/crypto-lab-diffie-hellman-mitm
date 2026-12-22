"""AES-256-GCM in plain Python, for this classroom game only.

This code is slow, and the time it needs depends on the key. Never use it for real data.
It takes no associated data, because the lab on the page uses none. The kit's tests compare it
with a published NIST test vector.
"""

import hmac


def _make_sbox():
    """The AES substitution table: the inverse of each byte, then a fixed mix of its bits."""
    table, value, inverse = [0x63] * 256, 1, 1
    while True:
        value ^= value << 1 ^ (0x11B if value & 0x80 else 0)  # multiply by 3
        inverse ^= inverse << 1  # the next lines divide by 3
        inverse ^= inverse << 2
        inverse ^= inverse << 4
        inverse = (inverse & 0xFF) ^ (0x09 if inverse & 0x80 else 0)
        spread = inverse * 0x101  # two copies, so that a shift works as a rotation
        table[value] = (spread ^ spread >> 4 ^ spread >> 5 ^ spread >> 6 ^ spread >> 7) & 0xFF ^ 0x63
        if value == 1:
            return bytes(table)


SBOX = _make_sbox()


def _round_keys(key):
    """Stretch the 32-byte key to 15 round keys of 16 bytes."""
    words, constant = [key[i:i + 4] for i in range(0, 32, 4)], 1
    for i in range(8, 60):
        word = words[-1]
        if i % 8 == 0:
            word = bytes(SBOX[byte] for byte in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant *= 2
        elif i % 8 == 4:
            word = bytes(SBOX[byte] for byte in word)
        words.append(bytes(a ^ b for a, b in zip(words[-8], word)))
    return [b"".join(words[i:i + 4]) for i in range(0, 60, 4)]


def _double(byte):
    return byte << 1 ^ (0x11B if byte & 0x80 else 0)


def _encrypt_block(round_keys, block):
    state = [a ^ b for a, b in zip(block, round_keys[0])]
    for number, round_key in enumerate(round_keys[1:], 1):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if number < 14:  # the last round does not mix the columns
            columns = [state[i:i + 4] for i in range(0, 16, 4)]
            state = [
                column[row] ^ column[0] ^ column[1] ^ column[2] ^ column[3] ^ _double(column[row] ^ column[(row + 1) % 4])
                for column in columns
                for row in range(4)
            ]
        state = [a ^ b for a, b in zip(state, round_key)]
    return bytes(state)


def _multiply(x, y):
    """Multiply two 128-bit values in the number system that GCM uses for its tag."""
    result = 0
    for position in reversed(range(128)):
        if x >> position & 1:
            result ^= y
        y = y >> 1 ^ (0xE1 << 120 if y & 1 else 0)
    return result


def _stream(round_keys, iv, data):
    """Encrypt or decrypt: XOR with the encrypted counter blocks 2, 3, 4 and so on."""
    out = bytearray()
    for start in range(0, len(data), 16):
        pad = _encrypt_block(round_keys, iv + (start // 16 + 2).to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(data[start:start + 16], pad))
    return bytes(out)


def _tag(round_keys, iv, ciphertext):
    factor = int.from_bytes(_encrypt_block(round_keys, bytes(16)), "big")
    data = ciphertext + bytes(-len(ciphertext) % 16) + (8 * len(ciphertext)).to_bytes(16, "big")
    value = 0
    for start in range(0, len(data), 16):
        value = _multiply(value ^ int.from_bytes(data[start:start + 16], "big"), factor)
    mask = _encrypt_block(round_keys, iv + (1).to_bytes(4, "big"))
    return bytes(a ^ b for a, b in zip(value.to_bytes(16, "big"), mask))


def encrypt(key, iv, message):
    """The ciphertext, with the 16-byte tag at its end."""
    round_keys = _round_keys(key)
    ciphertext = _stream(round_keys, iv, message)
    return ciphertext + _tag(round_keys, iv, ciphertext)


def decrypt(key, iv, data):
    """The message, or None when the tag shows that this key does not open it."""
    round_keys = _round_keys(key)
    ciphertext, tag = data[:-16], data[-16:]
    if not hmac.compare_digest(tag, _tag(round_keys, iv, ciphertext)):
        return None
    return _stream(round_keys, iv, ciphertext)
