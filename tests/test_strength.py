import math
import unittest

from offpass.generator import generate_password
from offpass.strength import (charset_size, check_password, crack_seconds, human_time,
                              load_common, naive_entropy)


def kinds(report):
    return {p["kind"] for p in report["patterns"]}


class EntropyTest(unittest.TestCase):
    def test_charset(self):
        self.assertEqual(charset_size("abc"), 26)
        self.assertEqual(charset_size("aB3"), 62)
        self.assertEqual(charset_size("aB3!"), 95)

    def test_naive(self):
        self.assertAlmostEqual(naive_entropy("abcd"), 4 * math.log2(26))
        self.assertEqual(naive_entropy(""), 0)

    def test_human_time(self):
        self.assertEqual(human_time(0.5), "less than a second")
        self.assertEqual(human_time(90), "1 minute")
        self.assertEqual(human_time(7200), "2 hours")
        self.assertEqual(human_time(crack_seconds(5000, 1)), "centuries")


class CheckTest(unittest.TestCase):
    def test_common_list(self):
        ranks = load_common()
        self.assertEqual(ranks["123456"], 1)
        r = check_password("password")
        self.assertTrue(r["common"])
        self.assertEqual(r["score"], 0)

    def test_leet_and_case(self):
        r = check_password("P@ssw0rd")
        self.assertIn("common", kinds(r))
        self.assertLess(r["bits"], 20)

    def test_patterns(self):
        self.assertIn("keyboard", kinds(check_password("7#fghjkl")))
        self.assertIn("sequence", kinds(check_password("Kx!mnopq")))
        self.assertIn("year", kinds(check_password("Gt#1987")))
        self.assertIn("repeat", kinds(check_password("zzzzzzzz9")))
        self.assertIn("word", kinds(check_password("harbor!")))

    def test_random_is_strong(self):
        for _ in range(20):
            r = check_password(generate_password(16))
            self.assertGreaterEqual(r["score"], 3)
            self.assertEqual(r["advice"], [])

    def test_never_above_naive(self):
        for pw in ("qwerty2024", "abc", "Summer1995!"):
            r = check_password(pw)
            self.assertLessEqual(r["bits"], r["naive_bits"])

    def test_empty_and_long(self):
        self.assertEqual(check_password("")["bits"], 0)
        r = check_password("a" * 500)
        self.assertLess(r["bits"], 80)

    def test_type(self):
        with self.assertRaises(TypeError):
            check_password(None)


if __name__ == "__main__":
    unittest.main()
