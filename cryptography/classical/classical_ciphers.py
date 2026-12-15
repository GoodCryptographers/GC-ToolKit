"""Classical cipher implementations and automated cryptanalysis helpers.

Python 3.9+ standard library only (zero third-party dependencies).
Designed for offline CTF challenge solving and classical cryptanalysis.
"""

from __future__ import annotations

# Standard English letter frequencies (a-z), summing to 1.0.
_ENGLISH_LETTER_FREQ: tuple[float, ...] = (
    0.08167,  # a
    0.01492,  # b
    0.02782,  # c
    0.04253,  # d
    0.12702,  # e
    0.02228,  # f
    0.02015,  # g
    0.06094,  # h
    0.06966,  # i
    0.00153,  # j
    0.00772,  # k
    0.04025,  # l
    0.02406,  # m
    0.06749,  # n
    0.07507,  # o
    0.01929,  # p
    0.00095,  # q
    0.05987,  # r
    0.06327,  # s
    0.09056,  # t
    0.02758,  # u
    0.00978,  # v
    0.02360,  # w
    0.00150,  # x
    0.01974,  # y
    0.00074,  # z
)

_POPCOUNT: tuple[int, ...] = tuple(bin(i).count("1") for i in range(256))


def _build_byte_scores() -> tuple[float, ...]:
    scores = [-1.0] * 256
    for byte_val in range(32, 127):
        scores[byte_val] = -0.01
    for byte_val in b"0123456789.,'\"!?-:;()\n\r\t":
        scores[byte_val] = 0.005
    scores[ord(" ")] = 0.1300
    for idx, freq in enumerate(_ENGLISH_LETTER_FREQ):
        scores[ord("a") + idx] = freq
        scores[ord("A") + idx] = 0.75 * freq
    return tuple(scores)


_BYTE_SCORES: tuple[float, ...] = _build_byte_scores()


def _is_ascii_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


def _shift_char(ch: str, shift: int) -> str:
    if "a" <= ch <= "z":
        return chr(ord("a") + (ord(ch) - ord("a") + shift) % 26)
    if "A" <= ch <= "Z":
        return chr(ord("A") + (ord(ch) - ord("A") + shift) % 26)
    return ch


def _chi_squared_english(text: str) -> float:
    counts = [0] * 26
    total = 0
    for ch in text:
        if "a" <= ch <= "z":
            counts[ord(ch) - ord("a")] += 1
            total += 1
        elif "A" <= ch <= "Z":
            counts[ord(ch) - ord("A")] += 1
            total += 1
    if total == 0:
        raise ValueError("Text must contain at least one ASCII letter")

    chi_sq = 0.0
    for count, freq in zip(counts, _ENGLISH_LETTER_FREQ):
        expected = total * freq
        diff = count - expected
        chi_sq += (diff * diff) / expected
    return chi_sq


def _english_bytes_score(data: bytes) -> float:
    if not data:
        raise ValueError("Data must not be empty")
    return sum(_BYTE_SCORES[b] for b in data) / len(data)


def caesar_encrypt(text: str, shift: int) -> str:
    """Encrypt ``text`` with a Caesar cipher shifting ASCII letters by ``shift``."""
    if isinstance(shift, bool) or not isinstance(shift, int):
        raise ValueError("shift must be an integer")
    norm_shift = shift % 26
    return "".join(_shift_char(ch, norm_shift) for ch in text)


def caesar_decrypt(text: str, shift: int) -> str:
    """Decrypt ``text`` encrypted with a Caesar cipher of ``shift``."""
    if isinstance(shift, bool) or not isinstance(shift, int):
        raise ValueError("shift must be an integer")
    return caesar_encrypt(text, -shift)


def break_caesar(ciphertext: str) -> tuple[int, str, float]:
    """Recover Caesar shift via English letter-frequency chi-squared scoring.

    Returns ``(shift, plaintext, chi_squared_score)`` where ``shift`` is in
    ``0..25`` and lower ``chi_squared_score`` indicates a closer English match.

    Raises:
        ValueError: If ``ciphertext`` contains no ASCII letters.
    """
    if not any(_is_ascii_alpha(ch) for ch in ciphertext):
        raise ValueError("Ciphertext must contain at least one ASCII letter")

    best_shift = 0
    best_plaintext = ciphertext
    best_score = float("inf")

    for shift in range(26):
        candidate = caesar_decrypt(ciphertext, shift)
        score = _chi_squared_english(candidate)
        if score < best_score:
            best_score = score
            best_shift = shift
            best_plaintext = candidate

    return best_shift, best_plaintext, best_score


def _normalize_vigenere_key(key: str) -> list[int]:
    if not key:
        raise ValueError("Vigenere key must not be empty")
    shifts: list[int] = []
    for ch in key:
        if not _is_ascii_alpha(ch):
            raise ValueError(f"Vigenere key must contain only ASCII letters, got {key!r}")
        shifts.append(ord(ch.lower()) - ord("a"))
    return shifts


def _vigenere_transform(text: str, key: str, sign: int) -> str:
    shifts = _normalize_vigenere_key(key)
    key_len = len(shifts)
    out: list[str] = []
    key_idx = 0
    for ch in text:
        if _is_ascii_alpha(ch):
            out.append(_shift_char(ch, sign * shifts[key_idx % key_len]))
            key_idx += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    """Encrypt ``text`` using a Vigenere cipher with ASCII alphabetic ``key``."""
    return _vigenere_transform(text, key, 1)


def vigenere_decrypt(text: str, key: str) -> str:
    """Decrypt ``text`` using a Vigenere cipher with ASCII alphabetic ``key``."""
    return _vigenere_transform(text, key, -1)


def _index_of_coincidence(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    counts = [0] * 26
    for ch in letters:
        counts[ord(ch) - ord("a")] += 1
    numerator = sum(c * (c - 1) for c in counts)
    return numerator / (n * (n - 1))


def estimate_vigenere_key_length(
    ciphertext: str,
    max_key_len: int = 16,
) -> list[tuple[int, float]]:
    """Rank candidate Vigenere key lengths using average Index of Coincidence.

    Returns a list of ``(key_len, average_ioc)`` sorted by descending IoC.

    Raises:
        ValueError: If ``max_key_len < 1`` or ``ciphertext`` has fewer than 2
            ASCII letters.
    """
    if isinstance(max_key_len, bool) or not isinstance(max_key_len, int) or max_key_len < 1:
        raise ValueError(f"max_key_len must be >= 1, got {max_key_len}")

    letters = "".join(ch.lower() for ch in ciphertext if _is_ascii_alpha(ch))
    if len(letters) < 2:
        raise ValueError("Ciphertext must contain at least 2 ASCII letters")

    upper = min(max_key_len, len(letters) // 2)
    results: list[tuple[int, float]] = []
    for k in range(1, upper + 1):
        cosets = [letters[offset::k] for offset in range(k)]
        avg_ioc = sum(_index_of_coincidence(coset) for coset in cosets) / k
        results.append((k, avg_ioc))

    results.sort(key=lambda item: (-item[1], item[0]))
    return results


_COMMON_ENGLISH_BIGRAMS: frozenset[str] = frozenset(
    {
        "th",
        "he",
        "in",
        "er",
        "an",
        "re",
        "on",
        "at",
        "en",
        "nd",
        "ti",
        "es",
        "or",
        "te",
        "of",
        "ed",
        "is",
        "it",
        "al",
        "ar",
        "st",
        "to",
        "nt",
        "ng",
        "se",
        "ha",
        "as",
        "ou",
        "io",
        "le",
    }
)


def _minimal_period_str(s: str, min_len: int = 1) -> str:
    n = len(s)
    for period in range(min_len, n // 2 + 1):
        if n % period == 0 and s[:period] * (n // period) == s:
            return s[:period]
    return s


def _vigenere_plaintext_loss(text: str, key_len: int) -> float:
    chi_sq = _chi_squared_english(text)
    letters = "".join(ch.lower() for ch in text if _is_ascii_alpha(ch))
    if len(letters) >= 2:
        bigram_hits = sum(
            1
            for i in range(len(letters) - 1)
            if letters[i : i + 2] in _COMMON_ENGLISH_BIGRAMS
        )
        bigram_rate = bigram_hits / (len(letters) - 1)
    else:
        bigram_rate = 0.0
    return chi_sq + 3.0 * key_len - 200.0 * bigram_rate


def break_vigenere(ciphertext: str, max_key_len: int = 16) -> tuple[str, str]:
    """Recover Vigenere key and plaintext using IoC and per-coset chi-squared.

    Returns ``(key, plaintext)`` with uppercase ASCII ``key``.

    Raises:
        ValueError: If ``max_key_len < 1`` or ``ciphertext`` has fewer than 2
            ASCII letters.
    """
    ranked = estimate_vigenere_key_length(ciphertext, max_key_len=max_key_len)
    letters = "".join(ch.lower() for ch in ciphertext if _is_ascii_alpha(ch))

    candidate_lens: list[int] = [k for k, _ in ranked[:5]]
    for k in list(candidate_lens[:2]):
        for d in range(1, k):
            if k % d == 0 and d not in candidate_lens:
                candidate_lens.append(d)

    best_key = ""
    best_plaintext = ""
    best_loss = float("inf")

    for k in candidate_lens:
        shifts: list[int] = []
        for offset in range(k):
            coset = letters[offset::k]
            shift, _, _ = break_caesar(coset)
            shifts.append(shift)
        raw_key = "".join(chr(ord("A") + s) for s in shifts)
        key = _minimal_period_str(raw_key, min_len=1)
        plaintext = vigenere_decrypt(ciphertext, key)
        loss = _vigenere_plaintext_loss(plaintext, len(key))
        if loss < best_loss - 1e-9 or (
            abs(loss - best_loss) <= 1e-9 and len(key) < len(best_key)
        ):
            best_loss = loss
            best_key = key
            best_plaintext = plaintext

    return best_key, best_plaintext


def single_byte_xor(data: bytes, key_byte: int) -> bytes:
    """XOR every byte of ``data`` with ``key_byte`` in ``0..255``."""
    if isinstance(key_byte, bool) or not isinstance(key_byte, int) or not (0 <= key_byte <= 255):
        raise ValueError(f"key_byte must be in 0..255, got {key_byte}")
    return bytes(b ^ key_byte for b in data)


def break_single_byte_xor(data: bytes) -> tuple[int, bytes, float]:
    """Recover a single-byte XOR key using printable ASCII + English scoring.

    Returns ``(key_byte, plaintext, score)`` with higher ``score`` indicating
    a better English match.

    Raises:
        ValueError: If ``data`` is empty.
    """
    if not data:
        raise ValueError("Data must not be empty")

    best_key = 0
    best_plain = b""
    best_score = float("-inf")

    for key_byte in range(256):
        candidate = single_byte_xor(data, key_byte)
        score = _english_bytes_score(candidate)
        if score > best_score:
            best_score = score
            best_key = key_byte
            best_plain = candidate

    return best_key, best_plain, best_score


def repeating_key_xor(data: bytes, key: bytes) -> bytes:
    """XOR ``data`` cyclically with non-empty ``key``."""
    if not key:
        raise ValueError("Key must not be empty")
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def hamming_distance(a: bytes, b: bytes) -> int:
    """Compute bit-level Hamming distance between equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"Byte strings must have equal length ({len(a)} != {len(b)})")
    return sum(_POPCOUNT[x ^ y] for x, y in zip(a, b))


def estimate_xor_key_sizes(
    data: bytes,
    min_size: int = 2,
    max_size: int = 40,
) -> list[tuple[int, float]]:
    """Rank candidate repeating-XOR key sizes by normalized Hamming distance.

    Returns ``(key_size, normalized_distance)`` sorted ascending by distance.

    Raises:
        ValueError: If ``min_size < 1``, ``max_size < min_size``, or ``data``
            is shorter than ``2 * min_size``.
    """
    if isinstance(min_size, bool) or not isinstance(min_size, int) or min_size < 1:
        raise ValueError(f"min_size must be >= 1, got {min_size}")
    if isinstance(max_size, bool) or not isinstance(max_size, int) or max_size < min_size:
        raise ValueError(f"max_size ({max_size}) must be >= min_size ({min_size})")
    if len(data) < 2 * min_size:
        raise ValueError(
            f"Data length ({len(data)}) must be at least 2 * min_size ({2 * min_size})"
        )

    upper = min(max_size, len(data) // 2)
    results: list[tuple[int, float]] = []

    for key_size in range(min_size, upper + 1):
        num_blocks = min(len(data) // key_size, 6)
        blocks = [data[i * key_size : (i + 1) * key_size] for i in range(num_blocks)]
        pair_dists: list[float] = []
        for i in range(num_blocks):
            for j in range(i + 1, num_blocks):
                pair_dists.append(hamming_distance(blocks[i], blocks[j]) / key_size)
        avg_dist = sum(pair_dists) / len(pair_dists)
        results.append((key_size, avg_dist))

    results.sort(key=lambda item: (item[1], item[0]))
    return results


def _minimal_period_bytes(b: bytes, min_len: int) -> bytes:
    n = len(b)
    for period in range(min_len, n // 2 + 1):
        if n % period == 0 and b[:period] * (n // period) == b:
            return b[:period]
    return b


def break_repeating_key_xor(
    data: bytes,
    min_size: int = 2,
    max_size: int = 40,
) -> tuple[bytes, bytes]:
    """Recover repeating-key XOR ``(key, plaintext)`` from ciphertext ``data``.

    Uses normalized Hamming distance to rank key sizes, then solves each
    transposed byte slice with :func:`break_single_byte_xor`.
    """
    ranked = estimate_xor_key_sizes(data, min_size=min_size, max_size=max_size)

    candidate_sizes: list[int] = [k for k, _ in ranked[:5]]
    for k in list(candidate_sizes[:2]):
        for d in range(min_size, k):
            if k % d == 0 and d not in candidate_sizes:
                candidate_sizes.append(d)

    best_key = b""
    best_plain = b""
    best_score = float("-inf")

    for key_size in candidate_sizes:
        key_bytes: list[int] = []
        for offset in range(key_size):
            key_byte, _, _ = break_single_byte_xor(data[offset::key_size])
            key_bytes.append(key_byte)
        raw_key = bytes(key_bytes)
        key = _minimal_period_bytes(raw_key, min_len=min_size)
        plain = repeating_key_xor(data, key)
        score = _english_bytes_score(plain)
        if score > best_score + 1e-9 or (
            abs(score - best_score) <= 1e-9 and (not best_key or len(key) < len(best_key))
        ):
            best_score = score
            best_key = key
            best_plain = plain

    return best_key, best_plain
