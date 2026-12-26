import string
import unittest

from offpass.generator import AMBIGUOUS, build_classes, generate_password, pool_size


class GeneratorTest(unittest.TestCase):
    def test_length(self):
        for n in (4, 16, 100):
            self.assertEqual(len(generate_password(n)), n)

    def test_has_every_class(self):
        for _ in range(200):
            pw = generate_password(4)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))

    def test_only_digits(self):
        pw = generate_password(30, lower=False, upper=False, symbols=False)
        self.assertTrue(pw.isdigit())

    def test_no_ambiguous(self):
        for _ in range(50):
            pw = generate_password(64, no_ambiguous=True)
            self.assertFalse(set(pw) & set(AMBIGUOUS))

    def test_extra_chars(self):
        pw = generate_password(10, lower=False, upper=False, digits=False, symbols=False, extra="xy")
        self.assertTrue(set(pw) <= {"x", "y"})
        self.assertEqual(pool_size(lower=False, upper=False, digits=False, symbols=False, extra="xyx"), 2)

    def test_dupes_between_classes(self):
        classes = build_classes(lower=True, upper=False, digits=False, symbols=False, extra="abc!")
        self.assertEqual(classes, [string.ascii_lowercase, "!"])

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            generate_password(3)
        with self.assertRaises(ValueError):
            generate_password(2000)
        with self.assertRaises(TypeError):
            generate_password("16")
        with self.assertRaises(TypeError):
            generate_password(True)
        with self.assertRaises(ValueError):
            generate_password(8, lower=False, upper=False, digits=False, symbols=False)


if __name__ == "__main__":
    unittest.main()
