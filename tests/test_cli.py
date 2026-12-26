import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from offpass.cli import main


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_gen(self):
        code, out, _ = run("gen", "-l", "20", "-n", "3")
        self.assertEqual(code, 0)
        lines = out.split()
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(len(x) == 20 for x in lines))

    def test_gen_json_and_verbose(self):
        code, out, _ = run("gen", "--json", "--no-symbols")
        data = json.loads(out)
        self.assertEqual(len(data["items"]), 1)
        self.assertGreater(data["bits"], 90)
        code, out, err = run("phrase", "-w", "4", "-v")
        self.assertIn("entropy", err)
        self.assertEqual(len(out.strip().split("-")), 4)

    def test_bad_args(self):
        self.assertEqual(run("gen", "-l", "2")[0], 2)
        self.assertEqual(run("phrase", "-n", "0")[0], 2)

    def test_check_exit_code(self):
        code, out, _ = run("check", "qwerty")
        self.assertEqual(code, 1)
        self.assertIn("very weak", out)
        code, out, _ = run("check", "--json", "k2#Lm9xQ!pZ4")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["score"], 3)
        self.assertEqual(run("check", "--min-score", "0", "qwerty")[0], 0)

    def test_check_stdin_and_prompt(self):
        with mock.patch("sys.stdin", io.StringIO("letmein\n")):
            code, out, _ = run("check", "-")
        self.assertIn("common", out)
        with mock.patch("getpass.getpass", return_value="dragon"):
            code, out, _ = run("check")
        self.assertEqual(code, 1)

    def test_check_limit(self):
        code, _, err = run("check", "x" * 2000)
        self.assertEqual(code, 2)
        self.assertIn("longer", err)


if __name__ == "__main__":
    unittest.main()
