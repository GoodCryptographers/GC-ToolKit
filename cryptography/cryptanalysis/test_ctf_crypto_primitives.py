"""Unit tests for offline CTF cryptanalysis primitives."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import sys
import unittest

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import ctf_crypto_primitives as ccp

# secp256k1 domain parameters for synthetic ECDSA nonce-reuse tests
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _secp256k1_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP256K1_P, -1, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return x3, y3


def _secp256k1_mul(k: int, point: tuple[int, int]) -> tuple[int, int]:
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k > 0:
        if k & 1:
            acc = _secp256k1_add(acc, addend)
        addend = _secp256k1_add(addend, addend)
        k >>= 1
    assert acc is not None
    return acc


class TestEgcdAndModinv(unittest.TestCase):
    def test_egcd_basic_and_signed(self) -> None:
        self.assertEqual(ccp.egcd(0, 0), (0, 0, 0))
        cases = [
            (240, 46),
            (46, 240),
            (17, 3120),
            (-240, 46),
            (240, -46),
            (-240, -46),
            (0, 15),
            (15, 0),
            (0, -15),
            ((1 << 1024) + 12345, (1 << 1023) + 67891),
        ]
        for a, b in cases:
            g, x, y = ccp.egcd(a, b)
            self.assertEqual(g, math.gcd(a, b))
            self.assertGreaterEqual(g, 0)
            self.assertEqual(a * x + b * y, g)

    def test_modinv_invertible_and_errors(self) -> None:
        self.assertEqual(ccp.modinv(17, 3120), 2753)
        self.assertEqual(ccp.modinv(-3, 11), 7)
        self.assertEqual(ccp.modinv(5, 1), 0)

        for bad_a, bad_m in [(6, 9), (0, 7), (14, 21)]:
            with self.assertRaises(ValueError):
                ccp.modinv(bad_a, bad_m)

    def test_modinv_zero_and_negative_moduli(self) -> None:
        for non_pos_m in (0, -1, -5, -17):
            with self.assertRaises(ValueError):
                ccp.modinv(3, non_pos_m)
        with self.assertRaises(ValueError):
            ccp.modinv(0, 0)
        with self.assertRaises(ValueError):
            ccp.modinv(0, -7)


class TestCrtAndIntegerNthRoot(unittest.TestCase):
    def test_crt_basic_and_validation(self) -> None:
        x, mod = ccp.crt([2, 3, 2], [3, 5, 7])
        self.assertEqual((x, mod), (23, 105))

        # Single congruence & unreduced remainders
        x_single, mod_single = ccp.crt([17], [11])
        self.assertEqual((x_single, mod_single), (6, 11))

        # Non-coprime moduli rejected
        with self.assertRaises(ValueError):
            ccp.crt([1, 3], [6, 10])

        # Empty or mismatched lengths rejected
        with self.assertRaises(ValueError):
            ccp.crt([], [])
        with self.assertRaises(ValueError):
            ccp.crt([1, 2], [3])
        with self.assertRaises(ValueError):
            ccp.crt([1], [0])

    def test_crt_adversarial_moduli_and_negative_remainders(self) -> None:
        # Non-coprime moduli rejected (2-modulus, 3-modulus, and duplicate moduli)
        for bad_rem, bad_mod in [
            ([1, 3], [6, 10]),
            ([1, 2, 3], [5, 7, 15]),
            ([1, 2], [5, 5]),
            ([1, 2, 3], [4, 6, 9]),
        ]:
            with self.assertRaises(ValueError):
                ccp.crt(bad_rem, bad_mod)

        # Zero and negative moduli rejected
        for bad_rem, bad_mod in [
            ([1], [0]),
            ([1], [-7]),
            ([1, 2], [3, 0]),
            ([1, 2], [3, -5]),
            ([1, 2], [0, 0]),
        ]:
            with self.assertRaises(ValueError):
                ccp.crt(bad_rem, bad_mod)

        # Negative remainders canonicalized to [0, M)
        x_neg, mod_neg = ccp.crt([-1, -2], [3, 5])
        self.assertEqual((x_neg, mod_neg), (8, 15))
        self.assertEqual(x_neg % 3, (-1) % 3)
        self.assertEqual(x_neg % 5, (-2) % 5)

    def test_integer_nth_root_exact_and_inexact(self) -> None:
        self.assertEqual(ccp.integer_nth_root(0, 3), (0, True))
        self.assertEqual(ccp.integer_nth_root(1, 5), (1, True))
        self.assertEqual(ccp.integer_nth_root(42, 1), (42, True))
        self.assertEqual(ccp.integer_nth_root(64, 2), (8, True))
        self.assertEqual(ccp.integer_nth_root(65, 2), (8, False))
        self.assertEqual(ccp.integer_nth_root(7, 100), (1, False))

        base = (1 << 300) + 987654321
        cube = base ** 3
        self.assertEqual(ccp.integer_nth_root(cube, 3), (base, True))
        self.assertEqual(ccp.integer_nth_root(cube - 1, 3), (base - 1, False))
        self.assertEqual(ccp.integer_nth_root(cube + 1, 3), (base, False))

        with self.assertRaises(ValueError):
            ccp.integer_nth_root(-1, 3)
        with self.assertRaises(ValueError):
            ccp.integer_nth_root(16, 0)

    def test_integer_nth_root_boundary_and_invalid_inputs(self) -> None:
        self.assertEqual(ccp.integer_nth_root(8, 3), (2, True))
        self.assertEqual(ccp.integer_nth_root(16, 4), (2, True))
        self.assertEqual(ccp.integer_nth_root(15, 4), (1, False))
        self.assertEqual(ccp.integer_nth_root(26, 3), (2, False))
        self.assertEqual(ccp.integer_nth_root(27, 3), (3, True))

        # Negative radicands (including even roots) and k <= 0 rejected
        for bad_y, bad_n in [
            (-1, 3),
            (-1, 2),
            (-16, 2),
            (-16, 4),
            (-27, 3),
            (16, 0),
            (16, -2),
            (0, 0),
            (0, -1),
        ]:
            with self.assertRaises(ValueError):
                ccp.integer_nth_root(bad_y, bad_n)

    def test_hastad_e3_rsa_broadcast_attack(self) -> None:
        # Distinct verified 128-bit primes with p_i % 3 == 2 so gcd(phi, 3) == 1
        p1 = 0x81000000000000000000000000000011
        q1 = 0x820000000000000000000000000001AB
        p2 = 0x83000000000000000000000000000015
        q2 = 0x84000000000000000000000000000089
        p3 = 0x85000000000000000000000000000019
        q3 = 0x8600000000000000000000000000005D

        moduli = [p1 * q1, p2 * q2, p3 * q3]
        self.assertEqual(len(set(moduli)), 3)

        msg = int.from_bytes(b"GC{hastad_crt_e3_broadcast_ok}", "big")
        self.assertLess(msg, min(moduli))

        e = 3
        ciphertexts = [pow(msg, e, n_i) for n_i in moduli]

        combined_ct, combined_mod = ccp.crt(ciphertexts, moduli)
        self.assertGreater(combined_mod, msg ** 3)
        recovered_m, is_exact = ccp.integer_nth_root(combined_ct, e)
        self.assertTrue(is_exact)
        self.assertEqual(recovered_m, msg)


class TestFermatFactor(unittest.TestCase):
    def test_fermat_factor_close_rsa_primes(self) -> None:
        # Two verified 256-bit primes separated by 10030
        p = 57896044618658097711785492504343953926634992332820282019728792003956564821041
        q = 57896044618658097711785492504343953926634992332820282019728792003956564831071
        n = p * q

        factors = ccp.fermat_factor(n, max_steps=100_000)
        self.assertEqual(factors, (p, q))

    def test_fermat_factor_edge_cases(self) -> None:
        self.assertEqual(ccp.fermat_factor(49), (7, 7))
        self.assertEqual(ccp.fermat_factor(2 * 101), (2, 101))
        self.assertIsNone(ccp.fermat_factor(2))
        self.assertIsNone(ccp.fermat_factor(17, max_steps=100))

        # Far-apart primes exhaust small step budget
        self.assertIsNone(ccp.fermat_factor(101 * 1_000_003, max_steps=50))

        with self.assertRaises(ValueError):
            ccp.fermat_factor(1)
        with self.assertRaises(ValueError):
            ccp.fermat_factor(15, max_steps=0)

    def test_fermat_factor_primes_evens_squares_and_invalid(self) -> None:
        # Squares (even and odd)
        self.assertEqual(ccp.fermat_factor(4), (2, 2))
        self.assertEqual(ccp.fermat_factor(9), (3, 3))
        self.assertEqual(ccp.fermat_factor(121), (11, 11))

        # Even composites
        self.assertEqual(ccp.fermat_factor(6), (2, 3))
        self.assertEqual(ccp.fermat_factor(100), (2, 50))

        # Primes return None even when step budget reaches trivial 1 * n
        self.assertIsNone(ccp.fermat_factor(3))
        self.assertIsNone(ccp.fermat_factor(997, max_steps=1000))

        for bad_n in (1, 0, -15):
            with self.assertRaises(ValueError):
                ccp.fermat_factor(bad_n)
        for bad_steps in (0, -3):
            with self.assertRaises(ValueError):
                ccp.fermat_factor(15, max_steps=bad_steps)


class TestWienerAttack(unittest.TestCase):
    def test_wiener_recovers_small_d(self) -> None:
        # 256-bit primes with q < p < 2*q
        p = 0xE29D4D14056267DF76963038DEAE6FD65159E8822A220CA9E886D9AF3BF1E3AB
        q = 0x9BBF5AD84757B02D2A1356B53A3FD73FA8C8D2CF5C175FD4D451C6C22E27D4D7
        self.assertLess(q, p)
        self.assertLess(p, 2 * q)

        n = p * q
        phi = (p - 1) * (q - 1)

        # Pick small d < (N^(1/4)) / 3 (~126 bits for 512-bit N); choose ~96-bit d
        d = 0x1A2B3C4D5E6F778899AABBCD
        while math.gcd(d, phi) != 1:
            d += 2
        e = ccp.modinv(d, phi)

        recovered_d = ccp.wiener_attack(e, n)
        self.assertEqual(recovered_d, d)

    def test_wiener_rejects_normal_rsa_exponent(self) -> None:
        p = 0xE29D4D14056267DF76963038DEAE6FD65159E8822A220CA9E886D9AF3BF1E3AB
        q = 0x9BBF5AD84757B02D2A1356B53A3FD73FA8C8D2CF5C175FD4D451C6C22E27D4D7
        n = p * q
        e = 65537
        self.assertIsNone(ccp.wiener_attack(e, n))

    def test_wiener_rejects_large_d_and_invalid_inputs(self) -> None:
        p = 0xE29D4D14056267DF76963038DEAE6FD65159E8822A220CA9E886D9AF3BF1E3AB
        q = 0x9BBF5AD84757B02D2A1356B53A3FD73FA8C8D2CF5C175FD4D451C6C22E27D4D7
        n = p * q
        phi = (p - 1) * (q - 1)

        # Non-vulnerable large-d RSA key also returns None
        d_large = (phi // 3) | 1
        while math.gcd(d_large, phi) != 1:
            d_large += 2
        e_from_large_d = ccp.modinv(d_large, phi)
        self.assertGreater(d_large.bit_length(), n.bit_length() // 2)
        self.assertIsNone(ccp.wiener_attack(e_from_large_d, n))

        # Non-coprime / prime-modulus / degenerate exponents return None
        self.assertIsNone(ccp.wiener_attack(2, n))
        self.assertIsNone(ccp.wiener_attack(n, n))
        self.assertIsNone(ccp.wiener_attack(65537, p))

        # Invalid exponent or modulus rejected
        for bad_e, bad_n in [(1, n), (0, n), (-5, n), (65537, 3), (65537, 0), (65537, -15)]:
            with self.assertRaises(ValueError):
                ccp.wiener_attack(bad_e, bad_n)


class TestEcdsaNonceReuse(unittest.TestCase):
    def test_recover_secp256k1_key_from_reused_nonce(self) -> None:
        d_true = int.from_bytes(
            hashlib.sha256(b"gc-toolkit-test-ecdsa-privkey").digest(), "big"
        ) % _SECP256K1_N
        k_true = int.from_bytes(
            hashlib.sha256(b"gc-toolkit-test-ecdsa-nonce").digest(), "big"
        ) % _SECP256K1_N

        rx, _ = _secp256k1_mul(k_true, _SECP256K1_G)
        r = rx % _SECP256K1_N
        self.assertNotEqual(r, 0)

        z1 = int.from_bytes(hashlib.sha256(b"first-message").digest(), "big")
        z2 = int.from_bytes(hashlib.sha256(b"second-message").digest(), "big")

        k_inv = ccp.modinv(k_true, _SECP256K1_N)
        s1 = (k_inv * (z1 + r * d_true)) % _SECP256K1_N
        s2 = (k_inv * (z2 + r * d_true)) % _SECP256K1_N

        recovered_k, recovered_d = ccp.recover_ecdsa_key_from_reused_nonce(
            _SECP256K1_N, z1, r, s1, z2, r, s2
        )
        self.assertEqual(recovered_k, k_true)
        self.assertEqual(recovered_d, d_true)

    def test_reject_mismatched_r_or_identical_messages(self) -> None:
        d_true = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
        k_true = 0xCAFEBABEDEADBEEF112233445566778899AABBCCDDEEFF001122334455667788
        rx, _ = _secp256k1_mul(k_true, _SECP256K1_G)
        r = rx % _SECP256K1_N

        z1 = int.from_bytes(hashlib.sha256(b"msg-a").digest(), "big")
        z2 = int.from_bytes(hashlib.sha256(b"msg-b").digest(), "big")
        k_inv = ccp.modinv(k_true, _SECP256K1_N)
        s1 = (k_inv * (z1 + r * d_true)) % _SECP256K1_N
        s2 = (k_inv * (z2 + r * d_true)) % _SECP256K1_N

        # Mismatched r rejected
        with self.assertRaises(ValueError):
            ccp.recover_ecdsa_key_from_reused_nonce(
                _SECP256K1_N, z1, r, s1, z2, r + 1, s2
            )

        # Identical messages (exact same z and s) rejected
        with self.assertRaises(ValueError):
            ccp.recover_ecdsa_key_from_reused_nonce(
                _SECP256K1_N, z1, r, s1, z1, r, s1
            )

        # Identical messages mod n rejected
        with self.assertRaises(ValueError):
            ccp.recover_ecdsa_key_from_reused_nonce(
                _SECP256K1_N, z1, r, s1, z1 + _SECP256K1_N, r, s1
            )

        # Zero r rejected
        with self.assertRaises(ValueError):
            ccp.recover_ecdsa_key_from_reused_nonce(
                _SECP256K1_N, z1, 0, s1, z2, 0, s2
            )

        # Degenerate zero private key d == 0 (mod n) rejected
        s1_zero_d = (k_inv * z1) % _SECP256K1_N
        s2_zero_d = (k_inv * z2) % _SECP256K1_N
        with self.assertRaises(ValueError):
            ccp.recover_ecdsa_key_from_reused_nonce(
                _SECP256K1_N, z1, r, s1_zero_d, z2, r, s2_zero_d
            )


if __name__ == "__main__":
    unittest.main()
