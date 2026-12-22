def recover(oracle) -> bytes:
    # You are Mallory. The shares A and B reach you first.
    # Alice and Bob get only the shares that you send them.
    info = oracle.info()
    p, g, A, B = info["p"], info["g"], info["A"], info["B"]
    print("p =", p, " g =", g)
    print("Alice sent A =", A)
    print("Bob sent   B =", B)

    # For now you pass both shares on unchanged. Alice gets B, and Bob gets A.
    sealed = oracle.send_shares(B, A)
    print("Alice's sealed message:", sealed["ciphertext"].hex())

    # TODO: change this program so that you can read Alice's message.
    # Bob must still receive the same text, and he must be able to open it.
    oracle.send_to_bob(sealed["iv"], sealed["ciphertext"])
    return sealed["ciphertext"]
