import math
import unittest

from offpass.passphrase import generate_passphrase, load_words, passphrase_entropy


class PassphraseTest(unittest.TestCase):
    def test_wordlist(self):
        words = load_words()
        self.assertGreater(len(words), 1000)
        self.assertEqual(len(words), len(set(words)))
        self.assertTrue(all(w.isalpha() and w.islower() for w in words))

    def test_words_and_sep(self):
        phrase = generate_passphrase(6, separator=".")
        parts = phrase.split(".")
        self.assertEqual(len(parts), 6)
        self.assertTrue(all(p in load_words() for p in parts))

    def test_capitalize_and_digit(self):
        phrase = generate_passphrase(4, capitalize=True, add_digit=True)
        parts = phrase.split("-")
        self.assertTrue(all(p[0].isupper() for p in parts))
        self.assertEqual(sum(c.isdigit() for c in phrase), 1)

    def test_custom_wordlist(self):
        phrase = generate_passphrase(3, separator=" ", wordlist=["a", "b", "a"])
        self.assertTrue(set(phrase.split()) <= {"a", "b"})
        with self.assertRaises(ValueError):
            generate_passphrase(3, wordlist=["only"])

    def test_entropy(self):
        n = len(load_words())
        self.assertAlmostEqual(passphrase_entropy(5), 5 * math.log2(n))
        self.assertGreater(passphrase_entropy(5, add_digit=True), passphrase_entropy(5))

    def test_bad_count(self):
        with self.assertRaises(ValueError):
            generate_passphrase(2)
        with self.assertRaises(TypeError):
            generate_passphrase(4.0)


if __name__ == "__main__":
    unittest.main()
