import secrets


def recover(oracle) -> bytes:
    info = oracle.info()
    p, g, A, B = info["p"], info["g"], info["A"], info["B"]

    # Choose two secret exponents of my own: m1 for Alice and m2 for Bob.
    m1 = 1 + secrets.randbelow(p - 2)
    m2 = 1 + secrets.randbelow(p - 2)

    # Alice gets my first share instead of B. Bob gets my second share instead of A.
    # Nobody checks who sent a share, so both of them go on.
    sealed = oracle.send_shares(pow(g, m1, p), pow(g, m2, p))

    # Alice raised my share to her exponent a. That is g^(m1 * a), the same number
    # as A^m1. So I have the key that she used, and I can read her message.
    message = oracle.decrypt(pow(A, m1, p), sealed["iv"], sealed["ciphertext"])

    # Bob's key comes from g^(m2 * b), the same number as B^m2. I seal the text again
    # with that key, because he cannot open the bytes that Alice wrote.
    again = oracle.encrypt(pow(B, m2, p), message)
    oracle.send_to_bob(again["iv"], again["ciphertext"])
    return message
