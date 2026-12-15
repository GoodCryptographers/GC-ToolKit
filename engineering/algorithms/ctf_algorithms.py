"""Offline pure-Python algorithms for CTF and engineering problem solving.

Python 3.9+ standard library only (zero third-party dependencies).
Includes number theory (Miller-Rabin, Brent's Pollard's rho, factorization)
and core graph/search primitives (Dijkstra, Kahn's topological sort, binary search).
"""

from __future__ import annotations

from collections import deque
import heapq
import math
from typing import Callable

# Deterministic bases for all 64-bit integers (and up to 3.317e24 per Sorenson & Webster).
_MR_BASES_64: tuple[int, ...] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

# Extended deterministic prime-base suite for integers >= 2^64.
_MR_BASES_EXTENDED: tuple[int, ...] = _MR_BASES_64 + (
    41,
    43,
    47,
    53,
    59,
    61,
    67,
    71,
    73,
    79,
    83,
    89,
    97,
    101,
    103,
    107,
    109,
    113,
    127,
)


def _sieve_small_primes(limit: int) -> tuple[int, ...]:
    is_prime = [True] * (limit + 1)
    is_prime[0] = False
    is_prime[1] = False
    for i in range(2, math.isqrt(limit) + 1):
        if is_prime[i]:
            for j in range(i * i, limit + 1, i):
                is_prime[j] = False
    return tuple(i for i, flag in enumerate(is_prime) if flag)


_SMALL_PRIMES: tuple[int, ...] = _sieve_small_primes(1000)


def is_probable_prime(n: int) -> bool:
    """Test primality using deterministic Miller-Rabin.

    Exact for all 64-bit integers (bases ``[2, 3, 5, 7, 11, 13, 17, 19, 23,
    29, 31, 37]``) and uses an extended deterministic prime-base set for
    larger integers.
    """
    if n < 2:
        return False

    bases = _MR_BASES_64 if n < (1 << 64) else _MR_BASES_EXTENDED
    for p in bases:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d >>= 1
        s += 1

    for a in bases:
        if a >= n:
            break
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False

    return True


def pollard_rho(n: int, seed: int = 1) -> int:
    """Find a non-trivial factor of composite ``n`` via Brent's Pollard's rho.

    Raises:
        ValueError: If ``n < 4`` or ``n`` is prime.
    """
    if n < 4:
        raise ValueError(f"n must be a composite integer >= 4, got {n}")
    if n % 2 == 0:
        return 2
    if is_probable_prime(n):
        raise ValueError(f"n={n} is prime; pollard_rho requires a composite integer")

    m = 128
    c = (seed % (n - 1)) or 1
    y_init = ((seed + 1) % (n - 1)) + 1

    while True:
        y = y_init
        r = 1
        q = 1
        g = 1
        x = y
        ys = y

        while g == 1:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1:
                ys = y
                step = min(m, r - k)
                for _ in range(step):
                    y = (y * y + c) % n
                    q = (q * abs(x - y)) % n
                g = math.gcd(q, n)
                k += m
            r <<= 1

        if g == n:
            while True:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
                if g > 1:
                    break

        if 1 < g < n:
            return g

        c = (c % (n - 1)) + 1
        y_init = ((y_init + 1) % (n - 1)) + 1


def factorize(n: int) -> list[int]:
    """Return sorted prime factorization of positive integer ``n``.

    Combines trial division, :func:`is_probable_prime`, and :func:`pollard_rho`.
    Returns ``[]`` for ``n == 1``.

    Raises:
        ValueError: If ``n < 1``.
    """
    if n < 1:
        raise ValueError(f"n must be >= 1, got {n}")
    if n == 1:
        return []

    factors: list[int] = []
    remaining = n
    for p in _SMALL_PRIMES:
        if p * p > remaining:
            break
        while remaining % p == 0:
            factors.append(p)
            remaining //= p

    if remaining == 1:
        return factors

    stack = [remaining]
    while stack:
        current = stack.pop()
        if current == 1:
            continue
        if is_probable_prime(current):
            factors.append(current)
            continue
        divisor = pollard_rho(current)
        stack.append(divisor)
        stack.append(current // divisor)

    factors.sort()
    return factors


def dijkstra(
    graph: dict[str, list[tuple[str, int]]],
    start: str,
) -> tuple[dict[str, int], dict[str, str | None]]:
    """Compute shortest paths from ``start`` in a non-negative weighted graph.

    Returns ``(distances, predecessors)`` for all reachable nodes.

    Raises:
        ValueError: If any edge has a negative weight or ``start`` is absent
            from ``graph``.
    """
    all_nodes: set[str] = set(graph.keys())
    for neighbors in graph.values():
        for neighbor, weight in neighbors:
            if weight < 0:
                raise ValueError(f"Dijkstra requires non-negative edge weights, got {weight}")
            all_nodes.add(neighbor)

    if start not in all_nodes:
        raise ValueError(f"Start node {start!r} not in graph")

    distances: dict[str, int] = {start: 0}
    predecessors: dict[str, str | None] = {start: None}
    heap: list[tuple[int, str]] = [(0, start)]

    while heap:
        dist_u, u = heapq.heappop(heap)
        if dist_u > distances.get(u, dist_u):
            continue
        for v, weight in graph.get(u, ()):
            new_dist = dist_u + weight
            if v not in distances or new_dist < distances[v]:
                distances[v] = new_dist
                predecessors[v] = u
                heapq.heappush(heap, (new_dist, v))

    return distances, predecessors


def topological_sort(
    nodes: list[str],
    edges: list[tuple[str, str]],
) -> list[str]:
    """Compute a topological ordering of ``nodes`` with directed ``edges`` (Kahn's algorithm).

    Raises:
        ValueError: If ``nodes`` contains duplicates, an edge references an
            unknown node, or the graph contains a cycle.
    """
    node_set = set(nodes)
    if len(node_set) != len(nodes):
        raise ValueError("nodes must not contain duplicates")

    adj: dict[str, list[str]] = {node: [] for node in nodes}
    indegree: dict[str, int] = {node: 0 for node in nodes}

    for u, v in edges:
        if u not in node_set or v not in node_set:
            raise ValueError(f"Edge ({u!r}, {v!r}) references unknown node")
        adj[u].append(v)
        indegree[v] += 1

    queue: deque[str] = deque(node for node in nodes if indegree[node] == 0)
    order: list[str] = []

    while queue:
        u = queue.popleft()
        order.append(u)
        for v in adj[u]:
            indegree[v] -= 1
            if indegree[v] == 0:
                queue.append(v)

    if len(order) != len(nodes):
        raise ValueError("Graph contains a cycle")

    return order


def binary_search_min(
    low: int,
    high: int,
    predicate: Callable[[int], bool],
) -> int | None:
    """Return smallest integer ``x`` in ``[low, high]`` with ``predicate(x)`` true.

    Assumes ``predicate`` is monotonic (``False`` up to a threshold, then ``True``).
    Returns ``None`` if ``predicate(x)`` is ``False`` for all ``x`` in ``[low, high]``.

    Raises:
        ValueError: If ``low > high``.
    """
    if low > high:
        raise ValueError(f"low ({low}) must be <= high ({high})")

    ans: int | None = None
    while low <= high:
        mid = low + (high - low) // 2
        if predicate(mid):
            ans = mid
            high = mid - 1
        else:
            low = mid + 1

    return ans
