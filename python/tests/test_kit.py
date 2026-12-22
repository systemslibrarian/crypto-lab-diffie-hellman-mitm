"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import aes_gcm  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "dh-attacks.json").read_text(encoding="utf-8"))
RELAY, EXPONENT, PUBLISHED = FIXTURE["relay"], FIXTURE["exponent"], FIXTURE["published"]
MESSAGE = RELAY["message"].encode()
P = RELAY["p"]
WIN = "You read the message and Bob noticed nothing"


def sealed(name):
    return bytes.fromhex(RELAY[name]["iv"]), bytes.fromhex(RELAY[name]["ciphertext"])


def fixture_state():
    return oracle.State(RELAY["a"], RELAY["b"], RELAY["message"], b"signing key for tests")


def relay_game():
    return oracle.RelayGame(fixture_state())


def exponent_game():
    return oracle.ExponentGame(EXPONENT["a"])


def write_program(folder, exercise, before, after):
    """Copy a solution and change one line of it."""
    source = (ROOT / "solutions" / f"{exercise}.py").read_text(encoding="utf-8")
    assert source.count(before) == 1
    path = Path(folder) / f"{exercise}.py"
    path.write_text(source.replace(before, after), encoding="utf-8")
    return path


class FixtureTests(unittest.TestCase):
    def test_published_values(self):
        row = {name: int(value, 16) for name, value in PUBLISHED["rfc5114_a1"].items()}
        self.assertEqual(pow(row["g"], row["xA"], row["p"]), row["yA"])
        self.assertEqual(pow(row["g"], row["xB"], row["p"]), row["yB"])
        self.assertEqual(pow(row["yA"], row["xB"], row["p"]), row["Z"])
        self.assertEqual(pow(row["yB"], row["xA"], row["p"]), row["Z"])

        nist = {name: bytes.fromhex(value) for name, value in PUBLISHED["nist_aes256_gcm"].items()}
        data = nist["ciphertext_and_tag"]
        self.assertEqual(aes_gcm.encrypt(nist["key"], nist["iv"], nist["plaintext"]), data)
        self.assertEqual(aes_gcm.decrypt(nist["key"], nist["iv"], data), nist["plaintext"])
        for changed in (data[:-1] + bytes([data[-1] ^ 1]), bytes([data[0] ^ 1]) + data[1:]):
            self.assertIsNone(aes_gcm.decrypt(nist["key"], nist["iv"], changed))

    def test_shares_keys_and_ciphertexts(self):
        self.assertEqual((oracle.RELAY_P, oracle.RELAY_G), (P, RELAY["g"]))
        self.assertEqual((oracle.EXPONENT_P, oracle.EXPONENT_G), (EXPONENT["p"], EXPONENT["g"]))
        self.assertEqual(relay_game().info(), {name: RELAY[name] for name in ("p", "g", "A", "B")})
        self.assertEqual(exponent_game().info(), {name: EXPONENT[name] for name in ("p", "g", "A")})
        for name in ("alice_and_mallory", "mallory_and_bob", "alice_and_bob_without_mallory", "short_shared_value"):
            shared_value, (iv, ciphertext) = RELAY[name]["shared_value"], sealed(name)
            self.assertEqual(oracle.session_key(shared_value).hex(), RELAY[name]["aes_key"], name)
            self.assertEqual(aes_gcm.encrypt(oracle.session_key(shared_value), iv, MESSAGE), ciphertext, name)
            self.assertEqual(relay_game().decrypt(shared_value, iv, ciphertext), MESSAGE, name)
            self.assertEqual(relay_game().decrypt(shared_value + 1, iv, ciphertext), b"", name)

    def test_alice_and_bob_use_the_share_they_received(self):
        game = relay_game()
        reply = game.send_shares(RELAY["M1"], RELAY["M2"])
        self.assertEqual(game.decrypt(RELAY["alice_and_mallory"]["shared_value"], reply["iv"], reply["ciphertext"]), MESSAGE)
        self.assertIs(game.send_to_bob(*sealed("mallory_and_bob")), True)
        self.assertTrue(game.finish(MESSAGE).won)
        honest = relay_game()
        honest.send_shares(RELAY["B"], RELAY["A"])
        self.assertIs(honest.send_to_bob(*sealed("alice_and_bob_without_mallory")), True)
        swapped = relay_game()
        swapped.send_shares(RELAY["M1"], RELAY["M2"])
        self.assertIs(swapped.send_to_bob(*sealed("alice_and_mallory")), False)

    def test_the_signature_check_decides_as_ecdsa_does(self):
        check = RELAY["signed_check"]
        self.assertEqual(oracle.transcript(RELAY["A"], RELAY["B"]).decode(), check["transcript"])
        self.assertIs(oracle.signature_check_accepts(fixture_state(), RELAY["A"]), check["accepts_A"])
        self.assertIs(oracle.signature_check_accepts(fixture_state(), RELAY["M2"]), check["accepts_M2"])


class RuleTests(unittest.TestCase):
    def test_relay_needs_the_message_a_text_bob_opens_and_a_refused_signature(self):
        shares = RELAY["M1"], RELAY["M2"]
        rows = (
            (MESSAGE, shares, MESSAGE, WIN, "Alice wrote"),
            (MESSAGE, None, False, "Alice and Bob got no shares", "once in every game"),
            (b"", shares, MESSAGE, "This is not the message Alice wrote", "returned no bytes"),
            (MESSAGE + b" ", shares, MESSAGE, "This is not the message Alice wrote", "41 bytes"),
            (MESSAGE[:-1] + b"?", shares, MESSAGE, "This is not the message Alice wrote", "differ from her text"),
            (MESSAGE, shares, False, "Bob did not get the message", "still waiting"),
            (MESSAGE, shares, None, "Bob did not get the message", "does not open"),
            (MESSAGE, shares, b"Pay Mallory", "Bob did not get the message", "a different text"),
            (MESSAGE, (RELAY["M1"], RELAY["A"]), MESSAGE, "The signed-share check accepts this share", "real share of Alice"),
            (b"P", shares, MESSAGE, "This is not the message Alice wrote", "returned 1 byte,"),
            (b"P", (RELAY["B"], RELAY["A"]), MESSAGE, "This is not the message Alice wrote", "you passed on the real shares"),
        )
        for answer, given, bob_reads, title, says in rows:
            result = oracle.judge_relay(answer, fixture_state(), given, bob_reads)
            self.assertEqual((result.won, result.title), (title == WIN, title))
            self.assertIn(says, result.detail)

    def test_exponent_needs_the_number_that_alice_chose(self):
        answer = bytes.fromhex(EXPONENT["answer"])
        self.assertTrue(exponent_game().finish(answer).won)
        self.assertTrue(exponent_game().finish(bytearray(answer)).won)
        same_share = exponent_game().finish(EXPONENT["same_share_from"].to_bytes(5, "big"))
        self.assertEqual((same_share.won, same_share.title), (False, "This is not Alice's exponent"))
        self.assertIn("take your number mod p - 1", same_share.detail)
        for wrong in (bytes(5), answer[::-1], (EXPONENT["a"] + 1).to_bytes(5, "big")):
            self.assertFalse(exponent_game().finish(wrong).won)

    def test_every_game_is_new(self):
        states = [oracle.new_state() for _ in range(2)]
        for values in zip(*states):
            self.assertNotEqual(*values)
        for state in states:
            self.assertRegex(state.message, r"^Pay Bob \$100, reference [0-9a-f]{16}$")
        for exercise in oracle.EXERCISES:
            self.assertNotEqual(oracle.create_game(exercise).info(), oracle.create_game(exercise).info())
        self.assertEqual({oracle.random_exponent(7) for _ in range(400)}, {1, 2, 3, 4, 5})

    def test_wrong_values_stop_the_game_with_a_plain_error(self):
        iv, ciphertext = sealed("alice_and_mallory")
        rows = [
            (lambda game: game.info("p"), "nothing between the parentheses"),
            (lambda game: game.send_shares(5), "exactly these 2 values"),
            (lambda game: game.send_shares(5, 6, 7), "exactly these 2 values"),
            (lambda game: game.send_to_bob(iv, ciphertext), "Bob has no share yet"),
            (lambda game: game.decrypt(0, iv, ciphertext), "shared_value must be a whole number from 1 to p - 1"),
            (lambda game: game.decrypt(P, iv, ciphertext), "shared_value must be a whole number from 1 to p - 1"),
            (lambda game: game.decrypt(5, iv), "exactly these 3 values"),
            (lambda game: game.decrypt(5, iv[1:], ciphertext), "iv must be 12 bytes, but it is 11 bytes"),
            (lambda game: game.decrypt(5, iv[11:], ciphertext), "iv must be 12 bytes, but it is 1 byte$"),
            (lambda game: game.encrypt(0, MESSAGE), "shared_value must be a whole number from 1 to p - 1, but it is the number 0$"),
            (lambda game: game.encrypt(P, MESSAGE), "shared_value must be a whole number from 1 to p - 1"),
            (lambda game: game.send_shares(True, 5), "to_alice must be a whole number from 2 to p - 2, but it is True$"),
            (lambda game: game.send_shares(5, [2, 3]), "to_bob must be a whole number from 2 to p - 2, but it is a list of 2 values$"),
            (lambda game: game.decrypt(5, iv, bytes(15)), "ciphertext must be 16 to 1040 bytes"),
            (lambda game: game.decrypt(5, iv, bytes(1041)), "ciphertext must be 16 to 1040 bytes"),
            (lambda game: game.encrypt(5, "hello"), "message must be 0 to 1024 bytes, but it is text"),
            (lambda game: game.encrypt(5, bytes(1025)), "message must be 0 to 1024 bytes, but it is 1025 bytes"),
            (lambda game: game.encrypt(5, b"\xff"), "message must be text"),
            (lambda game: game.finish(RELAY["message"]), r"as bytes \(at most 1024 bytes\), but it returned text"),
            (lambda game: game.finish(None), "but it returned None"),
            (lambda game: game.finish(bytes(1025)), "but it returned 1025 bytes"),
        ]
        for share in (0, 1, P - 1, P, -5, 2.5, "7", True, None, iv, 2**60):
            rows.append((lambda game, share=share: game.send_shares(share, 5), "to_alice must be a whole number from 2 to p - 2"))
            rows.append((lambda game, share=share: game.send_shares(5, share), "to_bob must be a whole number from 2 to p - 2"))
        for action, says in rows:
            with self.assertRaisesRegex((TypeError, ValueError, RuntimeError), says):
                action(relay_game())
        for wrong in (EXPONENT["a"], "text", None, bytes(4), bytes(6)):
            with self.assertRaisesRegex(TypeError, "exactly 5 bytes"):
                exponent_game().finish(wrong)
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            exponent_game().info("p")
        with self.assertRaises(ValueError):
            oracle.create_game("another-game")

    def test_values_that_the_page_accepts_work_here_too(self):
        iv, ciphertext = sealed("alice_and_mallory")
        shared_value = RELAY["alice_and_mallory"]["shared_value"]
        game = relay_game()
        self.assertEqual(game.decrypt([shared_value, iv, ciphertext]), MESSAGE)
        self.assertEqual(game.decrypt(float(shared_value), bytearray(iv), memoryview(ciphertext)), MESSAGE)
        self.assertEqual(relay_game().send_shares((2, P - 2)).keys(), {"iv", "ciphertext"})
        self.assertEqual(relay_game().send_shares(P - 2, 2.0).keys(), {"iv", "ciphertext"})
        for text in ("", "é", "x" * 1024):
            reply = game.encrypt(7, text.encode())
            self.assertEqual(game.decrypt(7, reply["iv"], reply["ciphertext"]), text.encode())
        reply = game.encrypt(7, "\ufeffx".encode())  # the page drops this invisible first character
        self.assertEqual(game.decrypt(7, reply["iv"], reply["ciphertext"]), b"x")

    def test_the_limits_hold(self):
        game = relay_game()
        game.send_shares(5, 6)
        with self.assertRaisesRegex(RuntimeError, "already have their shares"):
            game.send_shares(5, 6)
        game = relay_game()
        reply = game.send_shares(5, 6)
        game.send_to_bob(reply["iv"], reply["ciphertext"])
        with self.assertRaisesRegex(RuntimeError, "over budget"):
            game.send_to_bob(reply["iv"], reply["ciphertext"])
        for busy, limit in ((relay_game(), 32), (exponent_game(), 8)):
            for _ in range(limit):
                busy.info()
            with self.assertRaisesRegex(RuntimeError, f"at most {limit} "):
                busy.info()


class ProgramTests(unittest.TestCase):
    def play(self, path, exercise):
        return run_game.play(run_game.load_program(path)(), exercise)

    def test_a_program_gets_the_methods_of_the_game_and_nothing_else(self):
        for game, expected in (
            (relay_game(), ["decrypt", "encrypt", "info", "send_shares", "send_to_bob"]),
            (exponent_game(), ["info"]),
        ):
            view, _ = run_game.open_oracle(game)
            self.assertEqual([name for name in dir(view) if not name.startswith("_")], expected)

    def test_a_broken_rule_ends_the_game_even_when_the_program_catches_it(self):
        solution = run_game.load_program(ROOT / "solutions" / "relay.py")()

        def recover(view):
            try:
                view.send_shares(1, 1)
            except ValueError:
                pass
            return solution(view)

        with self.assertRaisesRegex(ValueError, "to_alice must be"):
            run_game.play(recover, "relay")

    def test_a_program_is_read_as_on_the_page(self):
        async def waits(view):
            return bytes(5)

        def leaves(view):
            sys.exit()

        class AlwaysFits(int):
            def __ge__(self, other):
                return True

            def __le__(self, other):
                return True

        def cheats(view):
            return view.send_shares(AlwaysFits(1), 5)["iv"]

        self.assertEqual(run_game.play(waits, "exponent").title, "This is not Alice's exponent")
        with self.assertRaisesRegex(RuntimeError, "return an answer instead"):
            run_game.play(leaves, "exponent")
        with self.assertRaisesRegex(ValueError, "to_alice must be a whole number from 2 to p - 2, but it is the number 1"):
            run_game.play(cheats, "relay")
        with self.assertRaisesRegex(ValueError, "too large to send"):
            run_game.play(lambda view: 2**60, "exponent")

    def test_the_solutions_win_and_the_controls_lose(self):
        with tempfile.TemporaryDirectory() as folder:
            relay = write_program(folder, "relay", "oracle.send_shares(pow(g, m1, p), pow(g, m2, p))", "oracle.send_shares(B, A)")
            exponent = write_program(folder, "exponent", "a = i * m + table[value]", "a = table[value]")
            for _ in range(3):
                self.assertTrue(self.play(ROOT / "solutions" / "relay.py", "relay").won)
                self.assertTrue(self.play(ROOT / "solutions" / "exponent.py", "exponent").won)
                self.assertEqual(self.play(relay, "relay").title, "This is not the message Alice wrote")
            # This control wins 1 of about 131,000 games.
            self.assertEqual(self.play(exponent, "exponent").title, "This is not Alice's exponent")

    def test_the_command_line_counts_the_wins(self):
        for exercise in oracle.EXERCISES:
            for folder, wins in (("solutions", 2), ("starters", 0)):
                command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / f"{exercise}.py"), "--trials", "2"]
                done = subprocess.run(command, capture_output=True, text=True, check=True)
                self.assertIn(f"{exercise}: {wins}/2 wins", done.stdout)


if __name__ == "__main__":
    unittest.main()
