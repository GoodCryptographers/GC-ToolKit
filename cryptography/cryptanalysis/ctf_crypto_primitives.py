"""Offline pure-Python cryptanalysis primitives for CTF challenge solving.

Python 3.9+ standard library only (zero third-party dependencies).
Designed for human-authored offline script assembly in authorized CTFs.
"""

from __future__ import annotations

import math
from typing import Iterator, Sequence


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Return ``(g, x, y)`` such that ``a * x + b * y == g == gcd(a, b)``.

    Uses an iterative algorithm so arbitrarily large integers (e.g. 4096-bit
    RSA moduli) will never hit Python's recursion limit. The returned ``g`` is
    always non-negative.
    """
    if a == 0 and b == 0:
        return 0, 0, 0

    sign_a = -1 if a < 0 else 1
    sign_b = -1 if b < 0 else 1
    r0, r1 = abs(a), abs(b)
    s0, s1 = 1, 0
    t0, t1 = 0, 1

    while r1 != 0:
        q, rem = divmod(r0, r1)
        r0, r1 = r1, rem
        s0, s1 = s1, s0 - q * s1
        t0, t1 = t1, t0 - q * t1

    return r0, sign_a * s0, sign_b * t0


def modinv(a: int, m: int) -> int:
    """Return the modular multiplicative inverse ``x`` with ``(a * x) % m == 1``.

    Raises:
        ValueError: If ``m <= 0`` or ``gcd(a, m) != 1``.
    """
    if m <= 0:
        raise ValueError(f"Modulus m must be positive, got {m}")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} is not invertible modulo {m} (gcd={g})")
    return x % m


def crt(remainders: Sequence[int], moduli: Sequence[int]) -> tuple[int, int]:
    """Solve a system of congruences via the Chinese Remainder Theorem.

    Given ``remainders = [r_0, ..., r_{k-1}]`` and pairwise coprime positive
    ``moduli = [m_0, ..., m_{k-1}]``, returns ``(x, M)`` where ``M = prod(m_i)``
    and ``0 <= x < M`` satisfies ``x % m_i == r_i % m_i`` for every ``i``.

    Raises:
        ValueError: If sequences are empty, differ in length, contain a
            non-positive modulus, or are not pairwise coprime.
    """
    if len(remainders) != len(moduli):
        raise ValueError(
            f"remainders and moduli must have equal length "
            f"({len(remainders)} != {len(moduli)})"
        )
    if not moduli:
        raise ValueError("At least one congruence is required")

    for m in moduli:
        if m <= 0:
            raise ValueError(f"All moduli must be positive, got {m}")

    x = remainders[0] % moduli[0]
    combined_mod = moduli[0]

    for r_i, m_i in zip(remainders[1:], moduli[1:]):
        g, s, _ = egcd(combined_mod, m_i)
        if g != 1:
            raise ValueError(
                f"Moduli must be pairwise coprime (gcd({combined_mod}, {m_i})={g})"
            )
        diff = (r_i - x) % m_i
        step = (diff * (s % m_i)) % m_i
        x = (x + combined_mod * step) % (combined_mod * m_i)
        combined_mod *= m_i

    return x, combined_mod


def integer_nth_root(y: int, n: int) -> tuple[int, bool]:
    """Return ``(root, is_exact)`` for the floor ``n``-th root of ``y >= 0``.

    Satisfies ``root ** n <= y < (root + 1) ** n`` and ``is_exact == (root ** n == y)``.

    Raises:
        ValueError: If ``y < 0`` or ``n <= 0``.
    """
    if n <= 0:
        raise ValueError(f"Root degree n must be positive, got {n}")
    if y < 0:
        raise ValueError(f"Radicand y must be non-negative, got {y}")

    if y == 0:
        return 0, True
    if y == 1 or n == 1:
        return y, True
    if n == 2:
        root = math.isqrt(y)
        return root, root * root == y
    if y.bit_length() <= n:
        # Since y >= 1 and y < 2**n, floor(y**(1/n)) == 1.
        return 1, False

    # Initial guess >= floor(y**(1/n)); convexity guarantees monotone convergence.
    x = 1 << ((y.bit_length() + n - 1) // n)
    n_minus_1 = n - 1
    while True:
        nxt = (n_minus_1 * x + y // (x ** n_minus_1)) // n
        if nxt >= x:
            break
        x = nxt

    while x ** n > y:
        x -= 1
    while (x + 1) ** n <= y:
        x += 1

    return x, (x ** n == y)


def fermat_factor(n: int, max_steps: int = 100_000) -> tuple[int, int] | None:
    """Attempt Fermat factorization of ``n`` for close prime factors.

    Returns ``(p, q)`` with ``1 < p <= q`` and ``p * q == n`` if found within
    ``max_steps`` increments of ``ceil(sqrt(n))``, otherwise ``None``.

    Raises:
        ValueError: If ``n < 2`` or ``max_steps < 1``.
    """
    if n < 2:
        raise ValueError(f"n must be >= 2, got {n}")
    if max_steps < 1:
        raise ValueError(f"max_steps must be >= 1, got {max_steps}")

    if n % 2 == 0:
        if n == 2:
            return None
        return 2, n // 2

    a = math.isqrt(n)
    if a * a == n:
        return a, a

    a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            if p <= 1:
                return None
            return (p, q) if p <= q else (q, p)
        a += 1

    return None


def _continued_fraction(num: int, den: int) -> Iterator[int]:
    """Yield continued fraction partial quotients of ``num / den``."""
    while den != 0:
        q, r = divmod(num, den)
        yield q
        num, den = den, r


def wiener_attack(e: int, n: int) -> int | None:
    """Recover small RSA private exponent ``d`` via Wiener's continued-fraction attack.

    Effective when ``d < (n ** 0.25) / 3`` (and occasionally slightly beyond).
    Returns the recovered private exponent ``d``, or ``None`` if no convergent
    yields a valid non-trivial factorization of ``n``.

    Raises:
        ValueError: If ``e <= 1`` or ``n <= 3``.
    """
    if e <= 1:
        raise ValueError(f"Public exponent e must be > 1, got {e}")
    if n <= 3:
        raise ValueError(f"Modulus n must be > 3, got {n}")

    h_prev2, h_prev1 = 0, 1
    k_prev2, k_prev1 = 1, 0

    for quotient in _continued_fraction(e, n):
        k = quotient * h_prev1 + h_prev2
        d = quotient * k_prev1 + k_prev2
        h_prev2, h_prev1 = h_prev1, k
        k_prev2, k_prev1 = k_prev1, d

        if k <= 0 or d <= 0:
            continue

        phi, rem = divmod(e * d - 1, k)
        if rem != 0 or phi <= 0 or phi >= n:
            continue

        # Solve x^2 - (n - phi + 1)x + n = 0 over the integers.
        sum_pq = n - phi + 1
        disc = sum_pq * sum_pq - 4 * n
        if disc < 0:
            continue

        sqrt_disc = math.isqrt(disc)
        if sqrt_disc * sqrt_disc != disc:
            continue
        if (sum_pq + sqrt_disc) % 2 != 0:
            continue

        p = (sum_pq + sqrt_disc) // 2
        q = (sum_pq - sqrt_disc) // 2
        if p > 1 and q > 1 and p * q == n:
            return d

    return None


def recover_ecdsa_key_from_reused_nonce(
    n: int,
    z1: int,
    r1: int,
    s1: int,
    z2: int,
    r2: int,
    s2: int,
) -> tuple[int, int]:
    """Recover ``(nonce_k, private_key_d)`` modulo prime order ``n`` from ECDSA nonce reuse.

    Given two ECDSA signatures ``(r1, s1)`` on message hash integer ``z1`` and
    ``(r2, s2)`` on ``z2`` produced with the same ephemeral nonce ``k``:
        ``k = (z1 - z2) * (s1 - s2)^(-1) mod n``
        ``d = r^(-1) * (s1 * k - z1) mod n``

    Raises:
        ValueError: If ``n <= 1``, ``r1 != r2``, ``r`` or ``s1`` or ``s2`` is 0
            modulo ``n``, ``z1 == z2 (mod n)``, recovered ``k`` or ``d`` is 0
            modulo ``n``, or modular inversion fails.
    """
    if n <= 1:
        raise ValueError(f"Curve order n must be > 1, got {n}")
    if r1 != r2:
        raise ValueError("r1 and r2 must be equal for ECDSA nonce-reuse recovery")

    r = r1 % n
    s1_mod = s1 % n
    s2_mod = s2 % n
    z1_mod = z1 % n
    z2_mod = z2 % n

    if r == 0:
        raise ValueError("Signature component r must be non-zero modulo n")
    if s1_mod == 0 or s2_mod == 0:
        raise ValueError("Signature components s1 and s2 must be non-zero modulo n")

    dz = (z1_mod - z2_mod) % n
    ds = (s1_mod - s2_mod) % n
    if dz == 0:
        raise ValueError("Message hashes z1 and z2 must be distinct modulo n")
    if ds == 0:
        raise ValueError("Signature values s1 and s2 must be distinct modulo n")

    k = (dz * modinv(ds, n)) % n
    if k == 0:
        raise ValueError("Recovered nonce k is zero modulo n")

    d = ((s1_mod * k - z1_mod) * modinv(r, n)) % n
    if d == 0:
        raise ValueError("Recovered private key d is zero modulo n")
    if (k * s1_mod - (z1_mod + r * d)) % n != 0 or (
        k * s2_mod - (z2_mod + r * d)
    ) % n != 0:
        raise ValueError("Recovered key failed ECDSA signature verification")

    return k, d
