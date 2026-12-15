"""Unit tests for CTF and engineering algorithms."""

from __future__ import annotations

import math
from pathlib import Path
import sys
import unittest

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import ctf_algorithms as alg


class TestPrimalityAndFactorization(unittest.TestCase):
    def test_is_probable_prime_small_carmichael_and_large(self) -> None:
        for non_prime in (-7, 0, 1, 4, 9, 15, 25, 49, 121):
            self.assertFalse(alg.is_probable_prime(non_prime))

        # Carmichael numbers must be rejected
        for carmichael in (561, 1105, 1729, 2465, 2821, 6601, 8911):
            self.assertFalse(alg.is_probable_prime(carmichael))

        for prime in (2, 3, 5, 11, 37, 101, 1009, 65537, (1 << 31) - 1, (1 << 61) - 1):
            self.assertTrue(alg.is_probable_prime(prime))

        # Large >64-bit primes & composites (Mersenne M89 and product of two 64-bit primes)
        m89 = (1 << 89) - 1
        self.assertTrue(alg.is_probable_prime(m89))
        p1 = 18446744073709551557  # largest prime < 2^64
        p2 = 18446744073709551533
        self.assertTrue(alg.is_probable_prime(p1))
        self.assertTrue(alg.is_probable_prime(p2))
        self.assertFalse(alg.is_probable_prime(p1 * p2))

    def test_pollard_rho_composites_and_errors(self) -> None:
        for composite in (4, 9, 25, 561, 1105, 8051, 1000003 * 1000033):
            factor = alg.pollard_rho(composite)
            self.assertGreater(factor, 1)
            self.assertLess(factor, composite)
            self.assertEqual(composite % factor, 0)

        for invalid in (0, 1, 2, 3, 17, 65537):
            with self.assertRaises(ValueError):
                alg.pollard_rho(invalid)

    def test_factorize_varied_inputs(self) -> None:
        self.assertEqual(alg.factorize(1), [])
        self.assertEqual(alg.factorize(2), [2])
        self.assertEqual(alg.factorize(561), [3, 11, 17])
        self.assertEqual(alg.factorize(1105), [5, 13, 17])
        self.assertEqual(alg.factorize(360), [2, 2, 2, 3, 3, 5])

        # Semiprime beyond trial-division cutoff (1000)
        n = 1000003 * 1000033 * 4
        factors = alg.factorize(n)
        self.assertEqual(factors, [2, 2, 1000003, 1000033])
        self.assertEqual(math.prod(factors), n)

        for bad in (0, -12):
            with self.assertRaises(ValueError):
                alg.factorize(bad)


class TestGraphsAndSearch(unittest.TestCase):
    def test_dijkstra_shortest_paths_and_negative_weight_error(self) -> None:
        graph = {
            "A": [("B", 4), ("C", 2)],
            "B": [("C", 5), ("D", 10)],
            "C": [("E", 3)],
            "D": [("F", 11)],
            "E": [("D", 4)],
            "F": [],
            "Z": [("F", 1)],  # unreachable from A
        }
        dists, preds = alg.dijkstra(graph, "A")
        self.assertEqual(dists, {"A": 0, "C": 2, "B": 4, "E": 5, "D": 9, "F": 20})
        self.assertIsNone(preds["A"])
        self.assertEqual(preds["D"], "E")
        self.assertEqual(preds["F"], "D")
        self.assertNotIn("Z", dists)

        bad_graph = {"A": [("B", 1)], "B": [("C", -2)], "C": []}
        with self.assertRaises(ValueError):
            alg.dijkstra(bad_graph, "A")

        with self.assertRaises(ValueError):
            alg.dijkstra(graph, "MISSING")

    def test_topological_sort_dag_and_cycle_detection(self) -> None:
        nodes = ["a", "b", "c", "d", "e"]
        edges = [("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"), ("d", "e")]
        order = alg.topological_sort(nodes, edges)
        self.assertEqual(len(order), len(nodes))
        pos = {node: idx for idx, node in enumerate(order)}
        for u, v in edges:
            self.assertLess(pos[u], pos[v])

        # Cycle detection
        with self.assertRaises(ValueError):
            alg.topological_sort(["a", "b", "c"], [("a", "b"), ("b", "c"), ("c", "a")])

        # Self-loop detection
        with self.assertRaises(ValueError):
            alg.topological_sort(["a", "b"], [("a", "a")])

        # Unknown node in edge / duplicate nodes
        with self.assertRaises(ValueError):
            alg.topological_sort(["a", "b"], [("a", "z")])
        with self.assertRaises(ValueError):
            alg.topological_sort(["a", "a"], [])

    def test_binary_search_min(self) -> None:
        self.assertEqual(alg.binary_search_min(0, 100, lambda x: x * x >= 50), 8)
        self.assertEqual(alg.binary_search_min(-10, 10, lambda x: x >= -3), -3)
        self.assertEqual(alg.binary_search_min(5, 5, lambda x: x == 5), 5)
        self.assertIsNone(alg.binary_search_min(0, 10, lambda x: x > 100))

        # Large integer search without overflow
        target = (1 << 100) + 123456789
        self.assertEqual(
            alg.binary_search_min(0, 1 << 105, lambda x: x >= target),
            target,
        )

        with self.assertRaises(ValueError):
            alg.binary_search_min(10, 5, lambda x: True)


if __name__ == "__main__":
    unittest.main()
