"""Unit tests for classical cipher implementations and cryptanalysis."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import classical_ciphers as cc

_ENGLISH_PROSE = (
    "Cryptography is the practice and study of techniques for secure communication "
    "in the presence of adversarial behavior. More generally, cryptography is about "
    "constructing and analyzing protocols that prevent third parties or the public "
    "from reading private messages. Modern cryptography intersects the disciplines "
    "of mathematics, computer science, information security, and electrical engineering."
)


class TestCaesarCipher(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip_preserves_case_and_punctuation(self) -> None:
        msg = "Attack at Dawn! Meet at 09:00, Grid-7."
        ct = cc.caesar_encrypt(msg, 13)
        self.assertEqual(ct, "Nggnpx ng Qnja! Zrrg ng 09:00, Tevq-7.")
        self.assertEqual(cc.caesar_decrypt(ct, 13), msg)
        self.assertEqual(cc.caesar_decrypt(cc.caesar_encrypt(msg, -5), -5), msg)
        self.assertEqual(cc.caesar_encrypt(msg, 26), msg)

    def test_break_caesar_recovers_shift_and_plaintext(self) -> None:
        for shift in (0, 3, 13, 19, 25):
            ct = cc.caesar_encrypt(_ENGLISH_PROSE, shift)
            rec_shift, rec_plain, score = cc.break_caesar(ct)
            self.assertEqual(rec_shift, shift)
            self.assertEqual(rec_plain, _ENGLISH_PROSE)
            self.assertGreaterEqual(score, 0.0)

    def test_caesar_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            cc.caesar_encrypt("hello", True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cc.caesar_decrypt("hello", "3")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cc.break_caesar("12345 !@#$%")


class TestVigenereCipher(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self) -> None:
        msg = "Attack at dawn! Bring 42 shields."
        ct = cc.vigenere_encrypt(msg, "LeMoN")
        self.assertEqual(cc.vigenere_decrypt(ct, "lemon"), msg)
        self.assertEqual(cc.vigenere_decrypt(ct, "LEMON"), msg)

    def test_ioc_key_length_and_break_vigenere(self) -> None:
        key = "CRYPTOGRAPHY"
        ct = cc.vigenere_encrypt(_ENGLISH_PROSE * 2, key)
        candidates = cc.estimate_vigenere_key_length(ct, max_key_len=16)
        self.assertTrue(len(candidates) > 0)
        # Key length 12 (or its divisor/multiple) should rank near the top with English IoC (~0.066).
        top_lengths = [k for k, _ in candidates[:3]]
        self.assertIn(len(key), top_lengths)
        top_ioc = dict(candidates)[len(key)]
        self.assertGreater(top_ioc, 0.055)

        rec_key, rec_plain = cc.break_vigenere(ct, max_key_len=16)
        self.assertEqual(rec_key, key)
        self.assertEqual(rec_plain, _ENGLISH_PROSE * 2)

    def test_vigenere_short_key_recovery(self) -> None:
        key = "LEMON"
        ct = cc.vigenere_encrypt(_ENGLISH_PROSE, key)
        rec_key, rec_plain = cc.break_vigenere(ct, max_key_len=16)
        self.assertEqual(rec_key, key)
        self.assertEqual(rec_plain, _ENGLISH_PROSE)

    def test_vigenere_validation_errors(self) -> None:
        for bad_key in ("", "KEY1", "AB CD", "élan"):
            with self.assertRaises(ValueError):
                cc.vigenere_encrypt("hello", bad_key)
            with self.assertRaises(ValueError):
                cc.vigenere_decrypt("hello", bad_key)
        with self.assertRaises(ValueError):
            cc.estimate_vigenere_key_length("a", max_key_len=5)
        with self.assertRaises(ValueError):
            cc.estimate_vigenere_key_length("abcdef", max_key_len=0)
        with self.assertRaises(ValueError):
            cc.break_vigenere("123!", max_key_len=8)


class TestXorCiphers(unittest.TestCase):
    def test_single_byte_xor_and_break(self) -> None:
        # Cryptopals Set 1 Challenge 3 classic vector
        ct = bytes.fromhex(
            "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
        )
        key_byte, plain, score = cc.break_single_byte_xor(ct)
        self.assertEqual(key_byte, ord("X"))
        self.assertEqual(plain, b"Cooking MC's like a pound of bacon")
        self.assertGreater(score, 0.0)
        self.assertEqual(cc.single_byte_xor(plain, key_byte), ct)

    def test_hamming_distance_cryptopals_vector(self) -> None:
        self.assertEqual(
            cc.hamming_distance(b"this is a test", b"wokka wokka!!!"),
            37,
        )
        self.assertEqual(cc.hamming_distance(b"\x00\xff", b"\x00\xff"), 0)
        self.assertEqual(cc.hamming_distance(b"\x00", b"\xff"), 8)

    def test_repeating_key_xor_and_break(self) -> None:
        key = b"ICE_CTF"
        plaintext = _ENGLISH_PROSE.encode("ascii")
        ct = cc.repeating_key_xor(plaintext, key)

        sizes = cc.estimate_xor_key_sizes(ct, min_size=2, max_size=20)
        self.assertIn(len(key), [k for k, _ in sizes[:3]])

        rec_key, rec_plain = cc.break_repeating_key_xor(ct, min_size=2, max_size=20)
        self.assertEqual(rec_key, key)
        self.assertEqual(rec_plain, plaintext)

    def test_xor_validation_errors(self) -> None:
        for bad_byte in (-1, 256, True):
            with self.assertRaises(ValueError):
                cc.single_byte_xor(b"abc", bad_byte)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cc.break_single_byte_xor(b"")
        with self.assertRaises(ValueError):
            cc.repeating_key_xor(b"abc", b"")
        with self.assertRaises(ValueError):
            cc.hamming_distance(b"ab", b"abc")
        with self.assertRaises(ValueError):
            cc.estimate_xor_key_sizes(b"abc", min_size=2, max_size=10)
        with self.assertRaises(ValueError):
            cc.estimate_xor_key_sizes(b"abcdefgh", min_size=0, max_size=4)
        with self.assertRaises(ValueError):
            cc.estimate_xor_key_sizes(b"abcdefgh", min_size=5, max_size=3)


if __name__ == "__main__":
    unittest.main()
