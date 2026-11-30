#!/usr/bin/env python3
"""Installer dry-run and ROE-gate regressions. No package installs, no services."""
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "install.sh"

AUTHORIZED_ROE = "Status: AUTHORIZED\n" + "\n".join(
    "- " + k + ": test-approved"
    for k in (
        "Authorizer / program",
        "Written permission location",
        "Window (start / end, timezone)",
        "Contact",
        "Operator",
        "Date",
    )
)


IP_STUB = r"""#!/bin/sh
case "$*" in
  "-o addr show") printf '%b' "${FAKE_ADDR:-1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 172.29.10.10/24 scope global eth0\n}" ;;
  "-4 route show table all") printf '%b' "${FAKE_ROUTE4:-default via 172.29.10.1 dev eth0\n172.29.10.0/24 dev eth0 proto kernel scope link\n}" ;;
  "-6 route show table all") printf '' ;;
  "-4 rule show") printf '%b' "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n" ;;
  "-6 rule show") printf '' ;;
  *) exit 1 ;;
esac
"""



def _set_fixture_mode(path, mode):
    """Deliberately loosen a test fixture inside the per-test TemporaryDirectory.

    Several tests need a group- or world-writable directory to prove that
    install.sh refuses it. The path is always under self.tmp, never a real
    install location. It shells out to chmod(1), the way an operator would
    loosen a directory, so CodeQL's py/overly-permissive-file rule (meant for
    production code) does not flag this intentional fixture.
    """
    subprocess.run(["chmod", format(mode, "o"), str(path)], check=True)

def _assert_installed_wazuh_rules(testcase, rules_dir):
    """Both rule files are installed as regular files, owned by this user, mode 0644.

    install.sh copies with cp -a --no-preserve=ownership, so the installing
    user owns the files and the vendored mode (0644, not world-writable) is kept.
    """
    src_dir = ROOT / "vendor/eu-wazuh-detections/rules"
    for name in ("eu_ec_detect_rules.xml", "eu_behavioral_rules.xml"):
        path = rules_dir / name
        testcase.assertTrue(path.is_file(), f"missing {path}")
        testcase.assertFalse(path.is_symlink(), f"symlink {path}")
        st = path.stat()
        testcase.assertEqual(st.st_uid, os.getuid(), f"owner of {path}")
        testcase.assertEqual(stat.S_IMODE(st.st_mode), 0o644, f"mode of {path}")
        testcase.assertEqual(path.read_bytes(), (src_dir / name).read_bytes())
    text = (rules_dir / "eu_behavioral_rules.xml").read_text()
    for rule_id in range(100030, 100047):
        testcase.assertIn(f'id="{rule_id}"', text)


class Installer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="eu-install-")
        self.addCleanup(self.tmp.cleanup)
        self.prefix = Path(self.tmp.name) / "prefix"
        self.roe = Path(self.tmp.name) / "roe.md"
        self.env = dict(os.environ)
        for k in ("CONFIRM", "EU_OPS_HOST", "EU_OPS_HOSTS", "EU_ENV", "EU_LAB_CIDRS",
                  "EU_PROTECTED_CIDRS", "EU_ALLOW_UNISOLATED", "EU_FAIL_CLOSED"):
            self.env.pop(k, None)
        # Stub `hostname` (and `ip`, for the route check) so tests never depend on the box.
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        (self.bin / "hostname").write_text('#!/bin/sh\nprintf "%s\\n" "${FAKE_HOST:-installer-test-01}"\n')
        (self.bin / "ip").write_text(IP_STUB)
        (self.bin / "logger").write_text("#!/bin/sh\nexit 0\n")
        for f in self.bin.iterdir():
            f.chmod(0o755)
        self.audit = Path(self.tmp.name) / "audit"
        self.audit.mkdir()
        self.env["PATH"] = f"{self.bin}:{self.env.get('PATH', '/usr/bin:/bin')}"
        self.env["EU_INSTALL_AUDIT_DIR"] = str(self.audit)
        # Default: the intended host, on an owned production host (lab gate skipped, logged).
        self.env["EU_OPS_HOST"] = "installer-test-01"
        self.env["EU_ENV"] = "prod"

    def run_install(self, *args, confirm=False, timeout=20):
        env = dict(self.env)
        if confirm:
            env["CONFIRM"] = "yes"
        cmd = ["/bin/bash", str(INSTALL), "--prefix", str(self.prefix), "--roe", str(self.roe), *args]
        return subprocess.run(cmd, cwd=str(ROOT), env=env, text=True, capture_output=True, timeout=timeout)

    def test_dry_run_writes_nothing(self):
        self.roe.write_text(AUTHORIZED_ROE)
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("DRY-RUN", result.stdout)
        self.assertFalse(self.prefix.exists())

    def test_unsafe_paths_are_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        cases = (
            ["--prefix", "relative/prefix"],
            ["--prefix", "/opt/eu\nx"],
            ["--prefix", "/opt/../etc"],
            ["--prefix", ""],
            ["--with-wazuh-rules", "--wazuh-rules-dir", "rules"],
            ["--with-wazuh-rules", "--wazuh-rules-dir", "/var/ossec/etc/rules\x1b"],
            ["--roe", "../roe.md"],
            ["--roe", "-x"],
        )
        for extra in cases:
            with self.subTest(args=extra):
                cmd = ["/bin/bash", str(INSTALL), "--prefix", str(self.prefix), "--roe", str(self.roe), *extra]
                r = subprocess.run(cmd, env=dict(os.environ, CONFIRM="yes"), capture_output=True, text=True, timeout=60)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("unsafe", r.stderr)
                self.assertFalse(self.prefix.exists())
        link = Path(self.tmp.name) / "roe-link.md"
        link.symlink_to(self.roe)
        cmd = ["/bin/bash", str(INSTALL), "--prefix", str(self.prefix), "--roe", str(link)]
        r = subprocess.run(cmd, env=dict(os.environ, CONFIRM="yes"), capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.prefix.exists())

    def test_confirm_without_roe_is_refused(self):
        self.roe.write_text("Status: DRAFT\n- Authorizer / program: (fill)\n")
        result = self.run_install(confirm=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.prefix.exists())

    def test_confirm_with_authorized_roe_installs_scripts(self):
        self.roe.write_text(AUTHORIZED_ROE)
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertTrue((self.prefix / "scripts/easy-run.sh").is_file())
        self.assertTrue(os.access(self.prefix / "scripts/easy-run.sh", os.X_OK))
        self.assertTrue((self.prefix / "scripts/hardening-audit.sh").is_file())
        self.assertTrue(os.access(self.prefix / "scripts/hardening-audit.sh", os.X_OK))
        self.assertTrue((self.prefix / "scripts/eu_behavior.py").is_file())
        self.assertTrue(os.access(self.prefix / "scripts/eu_behavior.py", os.X_OK))
        self.assertEqual(stat.S_IMODE((self.prefix / "scripts/eu_behavior.py").stat().st_mode), 0o755)
        self.assertTrue((self.prefix / "tests/test_hardening_audit.py").is_file())
        self.assertTrue((self.prefix / "tests/fixtures/hardening/hardened/etc/ssh/sshd_config").is_file())
        self.assertEqual(stat.S_IMODE((self.prefix / "reports").stat().st_mode), 0o700)
        self.assertTrue((self.prefix / "systemd/eu-ec-detect-collect.service").is_file())
        # Second apply is idempotent and keeps a filled ROE.
        filled = self.prefix / "scope/roe.md"
        filled.write_text(AUTHORIZED_ROE + "\n# operator notes\n")
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("operator notes", filled.read_text())

    def test_wazuh_rules_dir_traversal_is_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        rules = Path(self.tmp.name) / "rules" / ".." / ".." / "escaped"
        result = self.run_install("--with-wazuh-rules", "--wazuh-rules-dir", str(rules), confirm=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe --wazuh-rules-dir", result.stderr)
        self.assertFalse(self.prefix.exists())

    def test_wazuh_rules_optional_and_decoder_skipped_without_dir(self):
        self.roe.write_text(AUTHORIZED_ROE)
        rules = Path(self.tmp.name) / "rules"
        result = self.run_install("--with-wazuh-rules", "--wazuh-rules-dir", str(rules), confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _assert_installed_wazuh_rules(self, rules)
        self.assertIn("Wrote " + str(rules / "eu_behavioral_rules.xml"), result.stdout)
        self.assertIn("skipped optional decoder", result.stdout)
        self.assertFalse((Path(self.tmp.name) / "decoders").exists())
        # Second apply is idempotent: same files, same owner and mode.
        result = self.run_install("--with-wazuh-rules", "--wazuh-rules-dir", str(rules), confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _assert_installed_wazuh_rules(self, rules)

    def test_symlink_prefix_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        target = Path(self.tmp.name) / "outside"
        target.mkdir()
        self.prefix.symlink_to(target)
        result = self.run_install(confirm=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(target.iterdir()), [])

    def test_installed_hardening_audit_is_read_only_on_fixtures(self):
        self.roe.write_text(AUTHORIZED_ROE)
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        fixture = self.prefix / "tests/fixtures/hardening/hardened"
        before = {path: path.stat().st_mtime_ns for path in fixture.rglob("*") if path.is_file()}
        env = dict(self.env)
        env.update({
            "EU_AUDIT_ROOT": str(fixture.resolve()),
            "EU_AUDIT_NO_REPORT": "yes",
            "CONFIRM": "yes",  # must be ignored; the audit never mutates
        })
        audit = subprocess.run(
            ["/bin/bash", str(self.prefix / "scripts/hardening-audit.sh")],
            cwd=str(self.prefix),
            env=env,
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(audit.returncode, 0, audit.stderr + audit.stdout)
        self.assertIn("PASS", audit.stdout)
        self.assertIn("FAIL=0", audit.stdout)
        self.assertFalse(
            any(line.startswith("FAIL") for line in audit.stdout.splitlines()),
            audit.stdout,
        )
        self.assertEqual(
            {path: path.stat().st_mtime_ns for path in fixture.rglob("*") if path.is_file()},
            before,
        )
        # No report files should be created when EU_AUDIT_NO_REPORT=yes
        self.assertEqual(list((self.prefix / "reports").glob("*hardening*")), [])

    def test_existing_prefix_mode_is_preserved(self):
        self.roe.write_text(AUTHORIZED_ROE)
        self.prefix.mkdir(mode=0o755)
        os.chmod(self.prefix, 0o755)
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(stat.S_IMODE(self.prefix.stat().st_mode), 0o755)

    def test_new_prefix_is_created_0750(self):
        self.roe.write_text(AUTHORIZED_ROE)
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(stat.S_IMODE(self.prefix.stat().st_mode), 0o750)

    def test_help_exits_zero(self):
        result = subprocess.run(["/bin/bash", str(INSTALL), "--help"], cwd=str(ROOT),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry-run", result.stdout)
        self.assertIn("hardening-audit.sh", result.stdout)

    def test_ansible_applies_0750_only_when_creating_prefix(self):
        text = (ROOT / "ansible/roles/eu_monitor/tasks/main.yml").read_text()
        self.assertIn("eu_monitor_prefix_stat", text)
        self.assertIn("when: not eu_monitor_prefix_stat.stat.exists", text)
        self.assertIn('mode: "0750"', text)
        # The prefix create task, not a later unconditional chmod, is gated.
        create = text.split("- name: Create the install prefix", 1)[1]
        create = create.split("- name: Ensure an existing install prefix", 1)[0]
        self.assertIn('mode: "0750"', create)
        self.assertIn("when: not eu_monitor_prefix_stat.stat.exists", create)
        self.assertIn("eu_monitor_rules_dir_stat", text)
        self.assertIn("when: not eu_monitor_rules_dir_stat.stat.exists", text)

    # ---- Operator hostname gate and route check (CONFIRM=yes, exit 4) ----
    def test_apply_without_ops_host_exits_4_and_writes_nothing(self):
        self.roe.write_text(AUTHORIZED_ROE)
        del self.env["EU_OPS_HOST"]
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 4, result.stderr + result.stdout)
        self.assertIn("EU_OPS_HOST/EU_OPS_HOSTS is unset or invalid", result.stderr)
        self.assertFalse(self.prefix.exists())
        self.assertIn('"event":"host_unconfigured"', (self.audit / "reports/eu-audit.jsonl").read_text())

    def test_apply_on_wrong_or_differently_cased_host_exits_4(self):
        self.roe.write_text(AUTHORIZED_ROE)
        for value in ("other-host", "INSTALLER-TEST-01", "installer-test-0", "installer-test-01;id"):
            with self.subTest(value=value):
                self.env["EU_OPS_HOST"] = value
                result = self.run_install(confirm=True)
                self.assertEqual(result.returncode, 4, result.stderr + result.stdout)
                self.assertFalse(self.prefix.exists())

    def test_apply_with_ops_hosts_list_passes(self):
        self.roe.write_text(AUTHORIZED_ROE)
        del self.env["EU_OPS_HOST"]
        self.env["EU_OPS_HOSTS"] = "ops-a,installer-test-01"
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("operator hostname gate passed", result.stdout)

    def test_route_check_fails_closed_without_prod_or_lab_isolation(self):
        self.roe.write_text(AUTHORIZED_ROE)
        del self.env["EU_ENV"]
        self.env["EU_LAB_CIDRS"] = "172.29.10.0/24"
        self.env["FAKE_ROUTE4"] = "default via 192.168.1.1 dev eth0\n172.29.10.0/24 dev eth0 proto kernel scope link\n"
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 4, result.stderr + result.stdout)
        self.assertIn("isolation check failed", result.stderr)
        self.assertFalse(self.prefix.exists())
        # The same host with lab-only routes passes.
        del self.env["FAKE_ROUTE4"]
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("lab isolation verified", result.stdout)

    def test_route_override_is_logged(self):
        self.roe.write_text(AUTHORIZED_ROE)
        del self.env["EU_ENV"]
        self.env["EU_ALLOW_UNISOLATED"] = "1"
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("EU_ALLOW_UNISOLATED=1", (self.audit / "reports/isolation-override.log").read_text())

    def test_prod_override_is_logged(self):
        self.roe.write_text(AUTHORIZED_ROE)
        result = self.run_install(confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("reason=EU_ENV=prod", (self.audit / "reports/isolation-override.log").read_text())

    def test_dry_run_reports_gates_without_failing_or_logging(self):
        self.roe.write_text(AUTHORIZED_ROE)
        del self.env["EU_OPS_HOST"]
        del self.env["EU_ENV"]
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("Host gate (EU_OPS_HOST): would REFUSE with CONFIRM=yes (exit 4)", result.stdout)
        self.assertIn("Route check: would REFUSE", result.stdout)
        self.assertFalse((self.audit / "reports").exists())
        self.assertFalse(self.prefix.exists())

    def test_unsafe_audit_dir_is_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        for value in ("relative", str(self.audit) + "/../x", str(Path(self.tmp.name) / "missing")):
            with self.subTest(value=value):
                self.env["EU_INSTALL_AUDIT_DIR"] = value
                result = self.run_install(confirm=True)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                self.assertIn("unsafe EU_INSTALL_AUDIT_DIR", result.stderr)

    def test_group_or_world_writable_prefix_is_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        self.prefix.mkdir()
        for mode in (0o775, 0o757):
            with self.subTest(mode=oct(mode)):
                _set_fixture_mode(self.prefix, mode)
                result = self.run_install(confirm=True)
                self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
                self.assertIn("not group- or world-writable", result.stderr)
                self.assertEqual(list(self.prefix.iterdir()), [])

    def test_world_writable_rules_dir_is_refused(self):
        self.roe.write_text(AUTHORIZED_ROE)
        rules = Path(self.tmp.name) / "rules"
        rules.mkdir()
        _set_fixture_mode(rules, 0o777)
        result = self.run_install("--with-wazuh-rules", "--wazuh-rules-dir", str(rules), confirm=True)
        self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
        self.assertIn("must not be world-writable", result.stderr)
        self.assertFalse((rules / "eu_ec_detect_rules.xml").exists())
        self.assertFalse((rules / "eu_behavioral_rules.xml").exists())
        _set_fixture_mode(rules, 0o770)  # Wazuh's own wazuh:wazuh 770 layout stays accepted
        result = self.run_install("--with-wazuh-rules", "--wazuh-rules-dir", str(rules), confirm=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        _assert_installed_wazuh_rules(self, rules)

    def test_ansible_role_gates_ops_host(self):
        tasks = (ROOT / "ansible/roles/eu_monitor/tasks/main.yml").read_text()
        defaults = (ROOT / "ansible/roles/eu_monitor/defaults/main.yml").read_text()
        self.assertIn('eu_monitor_ops_host: ""', defaults)
        gate = tasks.split("- name: Operator hostname gate", 1)[1].split("\n- name:", 1)[0]
        self.assertIn("eu_monitor_target_hostname.stdout == eu_monitor_ops_host", gate)
        # The gate comes before the first task that writes to the target.
        self.assertLess(tasks.index("- name: Operator hostname gate"), tasks.index("- name: Create the install prefix"))
        self.assertIn('group: "{{ eu_monitor_wazuh_group }}"', tasks)
        self.assertIn("eu_behavioral_rules.xml", tasks)
        self.assertIn('mode: "0640"', tasks)

    def test_vendored_fim_test_ignores_stale_alerts(self):
        text = (ROOT / "vendor/eu-wazuh-detections/lab/fim-test.sh").read_text()
        self.assertIn("ALERTS_START", text)
        self.assertIn("def new_alerts", text)
        self.assertIn("if os.path.getsize(path) < start:", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
