def recover(oracle) -> bytes:
    info = oracle.info()
    p, g, A = info["p"], info["g"], info["A"]
    print("p =", p, " g =", g, " A =", A)

    # Alice chose a secret number a from 1 to p - 2 and sent A = g^a mod p.
    # You can check any number x yourself: x is right when pow(g, x, p) == A.
    a = 1
    print("Is a = 1?", pow(g, a, p) == A)

    # TODO: find a. Trying 1, 2, 3 and so on takes far too long,
    # because p has 34 bits and one game may use only 4 seconds.
    return a.to_bytes(5, "big")
