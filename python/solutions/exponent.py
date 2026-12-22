import math


def recover(oracle) -> bytes:
    info = oracle.info()
    p, g, A = info["p"], info["g"], info["A"]

    # Every exponent below p - 1 can be written as a = i * m + j, with i and j below m.
    m = math.isqrt(p) + 1

    # Baby steps: remember j for every value g^j mod p.
    table = {}
    value = 1
    for j in range(m):
        table[value] = j
        value = value * g % p

    # Giant steps: g^a = A means g^j = A / g^(i * m). So divide A by g^m again and
    # again, until the result is one of the values in the table.
    giant = pow(g, -m, p)
    value = A
    i = 0
    while value not in table:
        value = value * giant % p
        i += 1

    a = i * m + table[value]
    return a.to_bytes(5, "big")
