"""Unit tests for server/envfile.py."""
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "server"))

import envfile  # noqa: E402


class EnvFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="notes-envfile-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_parse_and_update_systemd_compatible(self):
        # Systemd preserves \n/\r/\t literally inside double quotes (only \\ and \" unescape),
        # supports line continuation with trailing \, rejects unclosed multiline quotes, and last wins.
        parsed = envfile.parse_env_text(
            "# comment\r\n; semi\r\n"
            "A =  plain  \r\n"
            'B="quoted val"\r\n'
            "C='single \"quoted\"'\r\n"
            'D="escaped \\"quote\\", \\$dollar and \\\\ slash"\r\n'
            'E="keep \\n and \\t literally"\r\n'
            "CONT=part1\\\r\npart2\r\n"
            "DUP=first\r\nDUP=second\r\n"
        )
        self.assertEqual(parsed["A"], "plain")
        self.assertEqual(parsed["B"], "quoted val")
        self.assertEqual(parsed["C"], 'single "quoted"')
        self.assertEqual(parsed["D"], 'escaped "quote", $dollar and \\ slash')
        self.assertEqual(parsed["E"], r"keep \n and \t literally")
        self.assertEqual(parsed["CONT"], "part1part2")
        self.assertEqual(parsed["DUP"], "second")

        # Strict mode rejects trailing backslash continuation and unquoted backslashes/quotes.
        with self.assertRaises(ValueError):
            envfile.parse_env_text("CONT=a\\\nb\n", strict=True)
        with self.assertRaises(ValueError):
            envfile.parse_env_text("RAW=a\\b\n", strict=True)
        self.assertEqual(envfile.parse_env_text('QUOTED="a\\$b"\n', strict=True)["QUOTED"], "a$b")

        # Unclosed quotes (multiline syntax) fail closed instead of misparsing subsequent lines.
        with self.assertRaises(ValueError):
            envfile.parse_env_text("BAD='line1\nNOTES_DB=/etc/other'\n")
        with self.assertRaises(ValueError):
            envfile.parse_env_text('BAD="line1\nNOTES_DB=/etc/other"\n')

        # Values containing backslashes are quoted & escaped so systemd won't eat the backslash.
        new_t, changed, eff = envfile.update_env_text("FOO=old\n", {"FOO": "a&b\\1|c$d"})
        self.assertTrue(changed)
        self.assertEqual(new_t, 'FOO="a&b\\\\1|c$d"\n')
        self.assertEqual(eff["FOO"], "a&b\\1|c$d")
        self.assertEqual(envfile.parse_env_text(new_t)["FOO"], "a&b\\1|c$d")

        # Whitespace values are double-quoted safely.
        new_t2, changed2, eff2 = envfile.update_env_text("", {"NOTES_DB": "/var/lib/my notes/notes.db"})
        self.assertTrue(changed2)
        self.assertEqual(eff2["NOTES_DB"], "/var/lib/my notes/notes.db")
        self.assertEqual(envfile.parse_env_text(new_t2)["NOTES_DB"], "/var/lib/my notes/notes.db")

        # Unsafe values with newline/NUL and invalid keys are rejected.
        with self.assertRaises(ValueError):
            envfile.update_env_text("", {"NOTES_DB": "/tmp/a\nBAD=1"})
        with self.assertRaises(ValueError):
            envfile.update_env_text("", {"BAD-KEY": "1"})

    def test_write_keep_nonempty_and_cli_without_root(self):
        tpl = os.path.join(self.tmp, "notes.env.template")
        with open(tpl, "w", encoding="utf-8", newline="\r\n") as fh:
            fh.write("NOTES_DB=/var/lib/notes-webapp/notes.db\r\nNOTES_PORT=8081\r\nNOTES_MODE=local\r\n")
        env_path = os.path.join(self.tmp, "notes.env")

        changed, eff = envfile.write_env_file(
            env_path,
            {"NOTES_PORT": "9090", "NOTES_MODE": "proxy", "COOKIE_SECURE": "1"},
            template_path=tpl,
        )
        self.assertTrue(changed)
        self.assertEqual(eff["NOTES_PORT"], "9090")
        self.assertEqual(eff["NOTES_MODE"], "proxy")
        self.assertEqual(eff["COOKIE_SECURE"], "1")
        with open(env_path, "rb") as fh:
            self.assertNotIn(b"\r", fh.read())

        # Re-run with keep_if_nonempty preserves existing value and stays idempotent.
        changed2, eff2 = envfile.write_env_file(
            env_path,
            {"NOTES_PORT": "8081", "NOTES_MODE": "local"},
            keep_if_nonempty=("NOTES_PORT", "NOTES_MODE"),
        )
        self.assertFalse(changed2)
        self.assertEqual(eff2["NOTES_PORT"], "9090")
        self.assertEqual(eff2["NOTES_MODE"], "proxy")

        # CLI set / get roundtrip works for unprivileged users (no --owner/--group required).
        self.assertEqual(
            envfile.main(["set", "--env-file", env_path, "NOTES_SUBPATH=/notes"]),
            0,
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = envfile.main(["get", "--env-file", env_path, "--key", "NOTES_SUBPATH"])
        self.assertEqual(rc, 0)
        self.assertEqual(buf.getvalue().strip(), "/notes")
        self.assertEqual(envfile.main(["get", "--env-file", env_path, "--key", "BAD-KEY"]), 2)
        self.assertFalse(any(f.endswith(".tmp") for f in os.listdir(self.tmp)))

    def test_symlinked_env_file_rejected(self):
        target = os.path.join(self.tmp, "real.env")
        link = os.path.join(self.tmp, "link.env")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("NOTES_PORT=8081\n")
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            envfile.write_env_file(link, {"NOTES_PORT": "9000"})


if __name__ == "__main__":
    unittest.main()
