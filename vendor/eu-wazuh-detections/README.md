# eu-wazuh-detections

Wazuh custom rules, optional decoders, and a **starter** dashboard derived from EmpowerU LLC's community access-monitoring toolkit ([eu-ec-detect-community](https://github.com/bravo1alpha95-dev/eu-ec-detect-community)).

**Defensive only. Owned systems only.** This pack does not include offensive detections, exploit content, or targeting of third-party systems.

## Tested on Wazuh 4.14.10

Custom rules were loaded into the official `wazuh/wazuh-manager:4.14.10` container and exercised with `wazuh-logtest` and the synthetic samples in [tests/samples/](tests/samples/). Nine of eleven rule IDs fired as the leaf alert with the expected parents through logtest. File-integrity rules 100020 and 100021 **loaded** in logtest (the FIM plugin decoder is not invoked there) and **fired** on a live manager + agent on 2026-11-13: 100020 on a realtime mtime change to `/usr/bin/ls`, 100021 on a realtime content change to `/etc/ssh/sshd_config`. How to repeat that lab: [docs/SETUP-WAZUH-LAB.md](docs/SETUP-WAZUH-LAB.md). On 2026-11-14 the starter dashboard was imported into Wazuh dashboard 4.14.10 and showed live alerts from the lab, and an attack-simulation run fired eight of the ten EmpowerU rule IDs on the live lab (the two off-hours rules only fire between 00:00 and 05:00 manager time). Details, parent-SID corrections (PAM 5501/5503 were swapped in the first draft), and leftover gaps are in [docs/LOGTEST.md](docs/LOGTEST.md).

Parent rule IDs can still vary by version. Re-run `wazuh-logtest` on **your** manager, and tune thresholds, hours, and match lists to your baseline, before you rely on the alerts. The `<time>` window uses the manager's local clock.

The dashboard export is a starter. It was tested on Wazuh dashboard 4.14.10 (OpenSearch Dashboards 2.19.6) only; other versions may need adjustments. See [dashboards/README.md](dashboards/README.md).

![Starter dashboard with live lab alerts](docs/images/starter-dashboard.png)

## Contents

| Path | What it is |
|---|---|
| [rules/eu_ec_detect_rules.xml](rules/eu_ec_detect_rules.xml) | Custom rules, IDs in the 100000+ range |
| [rules/eu_behavioral_rules.xml](rules/eu_behavioral_rules.xml) and [docs/BEHAVIORAL-DETECTION.md](docs/BEHAVIORAL-DETECTION.md) | Behavioral rules 100030-100046: process lineage and command lines (auditd), ransomware-style file bursts and persistence files (FIM), and findings from the community baseline/anomaly scorer |
| [examples/audit-behavioral.rules](examples/audit-behavioral.rules) | Starter auditd rules for 100030-100033 |
| [docs/RULE-MAP.md](docs/RULE-MAP.md) | Each rule, what it detects, and MITRE ATT&CK IDs (only where clearly accurate) |
| [decoders/eu_ec_detect_decoders.xml](decoders/eu_ec_detect_decoders.xml) | Optional classifier for collector JSON; the rules do not depend on it |
| [dashboards/eu-ec-detect-starter.ndjson](dashboards/eu-ec-detect-starter.ndjson) | Starter saved-object export (tested on Wazuh dashboard 4.14.10) |
| [examples/ossec-agent-snippets.conf](examples/ossec-agent-snippets.conf) | Optional agent FIM and manager-address snippets |
| [docs/SETUP-WAZUH-LAB.md](docs/SETUP-WAZUH-LAB.md) | Step-by-step Docker lab (manager + agent) and official single-node install notes |
| [lab/](lab/) | Compose file and `fim-test.sh` for that Docker lab, plus the opt-in indexer + dashboard overlay (`lab/dashboard/`) |
| [lab/simulate/](lab/simulate/) and [docs/ATTACK-SIMULATION.md](docs/ATTACK-SIMULATION.md) | Dry-run-by-default attack simulation that fires each rule on the lab agent and reports the rule IDs |
| [sigma/](sigma/README.md) | Sigma ports of every rule except the scorer-finding rules 100040-100046 (experimental), two Windows Sigma-only behavioral rules, and a Wazuh ID → Sigma file mapping; converts to Splunk and Elasticsearch |

Related: [eu-monitor-installer](https://github.com/bravo1alpha95-dev/eu-monitor-installer) can copy these rules onto a manager you operate (dry-run by default). Documentation site: [eu-security-site](https://github.com/bravo1alpha95-dev/eu-security-site).

## Rule summary

| ID | Detects | MITRE |
|---|---|---|
| 100002 | Unexpected process often used as a network listener (`nc`, `ncat`, `socat`, `python -m http`, `busybox`) | T1571 |
| 100010 | Multiple failed PAM/syslog logins from one source | T1110 |
| 100016 | Multiple failed SSH logins from one source | T1110 |
| 100011 | Successful PAM/syslog login after that burst | T1110, T1078 |
| 100017 | Successful SSH login after that burst | T1110, T1078 |
| 100012 | Successful PAM/syslog login between 00:00 and 05:00 | none (baseline deviation) |
| 100018 | Successful SSH login between 00:00 and 05:00 | none (baseline deviation) |
| 100013 | Successful SSH login as root | T1078 |
| 100020 | FIM change under `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` | none |
| 100021 | FIM change on `sshd_config` or sudoers paths | none |
| 100030 | Web server account started a shell or interpreter (auditd) | T1505.003, T1059.004 |
| 100031 | Interpreter ran a script from a temp directory (auditd) | T1059 |
| 100032 | Program executed from a temp directory (auditd) | T1059 |
| 100033 | curl/wget or base64 decode piped to a shell (auditd) | T1059.004, T1105 |
| 100034 | New file with a ransom-note style name (FIM) | T1486 |
| 100035-100037 | 50 file modifications / deletions / new files in 60 s on one agent (FIM) | T1486 (100036 also T1485) |
| 100038-100039 | Account, scheduler, loader, service, or `authorized_keys` file modified / added (FIM) | T1098, T1543.002, T1053.003 |
| 100040-100046 | Findings from the community baseline and anomaly scorer: beacons, rare destinations, volume, lineage, file bursts, new listeners | see [RULE-MAP](docs/RULE-MAP.md) |

Behavioral rules are heuristics: they fire on synthetic samples and a live FIM test, but no detection or false-positive rate has been measured. See [docs/BEHAVIORAL-DETECTION.md](docs/BEHAVIORAL-DETECTION.md).

See [docs/RULE-MAP.md](docs/RULE-MAP.md) for parent SIDs, rationale, and what was intentionally not mapped to ATT&CK.

## Install (manager you operate)

1. Back up the manager configuration and take a snapshot.
2. Copy `rules/eu_ec_detect_rules.xml` (and, if you want the behavioral rules, `rules/eu_behavioral_rules.xml`) to the manager custom-rules directory (commonly `/var/ossec/etc/rules/` on a Wazuh manager). Set ownership and mode to match the other rule files.
3. Optionally copy `decoders/eu_ec_detect_decoders.xml` to the custom-decoders directory if you will ingest collector JSON.
4. On the manager, run `wazuh-logtest` against the samples in `tests/samples/` (and your own logs) for your Wazuh version. Confirm parent SIDs still mean what [docs/RULE-MAP.md](docs/RULE-MAP.md) assumes. On 4.14.10: 5501 is PAM **success**, 5503 is PAM **failure**; SSH "Failed password" is 5760.
5. Restart or reload the manager only after that review, and only on a system you own, under your own change control.

The [eu-monitor-installer](https://github.com/bravo1alpha95-dev/eu-monitor-installer) Ansible role can perform the copy in check mode (`--check`) first.

Do not paste unreviewed production alerts into public issues.

## Checks

```bash
python3 tests/test_xml_wellformed.py
# After copying rules onto a manager you operate (see tests/samples/README.md):
#   cat tests/samples/100013-ssh-root-success.log | /var/ossec/bin/wazuh-logtest
```

GitHub Actions runs the well-formedness, uniqueness, and ID-range checks, `bash -n` and ShellCheck, and a **`wazuh-logtest` version matrix** on every push and pull request. The matrix runs the samples on `wazuh/wazuh-manager` 4.14.10, 4.14.0, 4.13.1, 4.12.0, 4.10.1 and 4.8.2, and all six pass 14/14. Results and two image quirks it found are in [docs/VERSION-MATRIX.md](docs/VERSION-MATRIX.md). Run one version yourself with `EU_WAZUH_VERSION=4.12.0 tests/logtest/run-logtest.sh` (needs Docker). FIM rules 100020 and 100021 cannot fire in logtest; they were verified on a live manager and agent.

A second job lints the [Sigma ports](sigma/README.md) with `sigma check` and test-converts each one to Splunk, ES|QL, and Lucene (`bash sigma/validate.sh`).

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 EmpowerU LLC.

Vulnerability reports: see [SECURITY.md](SECURITY.md) and bravo1alpha95@gmail.com.
