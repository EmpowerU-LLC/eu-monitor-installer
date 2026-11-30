#!/usr/bin/env python3
"""Offline input-validation tests for lab/dashboard/dashboard.sh (no Docker needed).

Covers: path overrides with '..' / control characters / shell metacharacters, compose
project and bind-address validation, credentials.env permission checks, and exact-key
credential reads (no regex built from the key, unsafe values refused)."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "lab/dashboard/dashboard.sh"


def run(args, env=None):
    e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp")}
    e.update(env or {})
    return subprocess.run(["bash", *args], cwd=ROOT, env=e, capture_output=True, text=True, timeout=60)


class DashboardInputs(unittest.TestCase):
    def test_plan_with_defaults(self):
        r = run([str(SCRIPT), "plan"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Plan (nothing changes", r.stdout)

    def test_bad_paths_rejected(self):
        for var, value in (("EU_LAB_GEN_DIR", "/tmp/../etc"), ("EU_LAB_GEN_DIR", "/tmp/a\nb"),
                           ("EU_LAB_GEN_DIR", "/tmp/$(id)"), ("EU_LAB_GEN_DIR", "/tmp/`id`"),
                           ("EU_LAB_GEN_DIR", "/tmp/a#b"), ("EU_LAB_GEN_DIR", ""),
                           ("EU_LAB_DIR", "../.."), ("EU_LAB_DIR", "-x")):
            with self.subTest(var=var, value=value):
                r = run([str(SCRIPT), "plan"], {var: value})
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(var, r.stderr)

    def test_project_and_bind_validated(self):
        for var, value in (("EU_LAB_PROJECT", "Bad Project"), ("EU_LAB_PROJECT", "x;id"),
                           ("EU_LAB_INDEXER_BIND", "0.0.0.0;id"), ("EU_LAB_DASHBOARD_BIND", "localhost")):
            with self.subTest(var=var, value=value):
                r = run([str(SCRIPT), "plan"], {var: value})
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        r = run([str(SCRIPT), "plan"], {"EU_LAB_DASHBOARD_BIND": "::1", "EU_LAB_PROJECT": "wazuh-lab2"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def _cred(self, content, key, mode=0o600):
        with tempfile.TemporaryDirectory() as t:
            creds = Path(t) / "credentials.env"
            creds.write_text(content)
            creds.chmod(mode)
            fns = SCRIPT.read_text()
            start = fns.index("die() {")
            body = "\n".join(l for l in fns[start:].splitlines() if l.startswith("die() {"))
            extract = ("sed -n '/^creds_ok() {/,/^}/p; /^cred() {/,/^}/p; /^eu_bad_value() /p' " + str(SCRIPT))
            script = (body + "\n" + f'CREDS="{creds}"\neval "$({extract})"\n' +
                      f'v="$(cred {key})"; echo "rc=$? val=[$v]"')
            return run(["-c", script])

    def test_cred_exact_key_and_safe_values(self):
        good = "EU_LAB_API_PASSWORDX=wrong\nEU_LAB_API_PASSWORD=Ab3.-xyz+Q!\n"
        self.assertIn("rc=0 val=[Ab3.-xyz+Q!]", self._cred(good, "EU_LAB_API_PASSWORD").stdout)
        # '.' in the key is literal, not a regex wildcard.
        self.assertNotIn("rc=0", self._cred("EU_LAB_API_PASSWORD=x1\n", "EU_LAB.API_PASSWORD").stdout)
        for bad in ('pa"ss', "pa\\ss", "pa$s", "pa`s", "pa ss", "pa'ss", ""):
            with self.subTest(value=bad):
                r = self._cred(f"EU_LAB_API_PASSWORD={bad}\n", "EU_LAB_API_PASSWORD")
                self.assertIn("val=[]", r.stdout)
                self.assertIn("unsupported characters", r.stderr)

    def test_cred_refuses_writable_file(self):
        for mode in (0o620, 0o602, 0o666):
            with self.subTest(mode=oct(mode)):
                r = self._cred("EU_LAB_API_PASSWORD=Ab3.-xyz\n", "EU_LAB_API_PASSWORD", mode)
                self.assertIn("val=[]", r.stdout)
                self.assertIn("not group- or world-writable", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
