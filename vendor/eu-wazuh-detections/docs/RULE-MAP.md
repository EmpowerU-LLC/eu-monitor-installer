# Rule map — eu-wazuh-detections

Custom rules live in `rules/eu_ec_detect_rules.xml` (access monitoring, 100002-100021) and `rules/eu_behavioral_rules.xml` (behavioral, 100030-100046; see [BEHAVIORAL-DETECTION.md](BEHAVIORAL-DETECTION.md)). IDs are in the Wazuh custom range (100000+).

**Verified with `wazuh-logtest` against `wazuh/wazuh-manager:4.14.10` on 2026-11-13.** File-integrity rules 100020 and 100021 were also verified on a live manager + agent the same day (logtest cannot invoke the FIM plugin decoder). See [LOGTEST.md](LOGTEST.md) and [SETUP-WAZUH-LAB.md](SETUP-WAZUH-LAB.md). Parent SIDs below are those confirmed on 4.14.10; they can still change between versions, so confirm them on your manager before deploying. Tune frequencies, hours, and match lists to your baseline.

The `<time>` option uses the **manager's local clock**, not the timestamp in the log.

MITRE ATT&CK identifiers are included only where the mapping is clearly accurate. Absence of a MITRE ID is intentional.

| Rule ID | What it detects | Parent / correlation (4.14.10) | MITRE ATT&CK | Source in the toolkit | logtest on 4.14.10 |
|---|---|---|---|---|---|
| 100002 | Start of a process commonly used as an unexpected network listener (`nc`, `ncat`, `socat`, `python -m http`, `busybox`) | `if_sid` 530 (process-monitoring command output) | T1571 Non-Standard Port | `anomaly-checks.sh` unexpected-listener check | fired (all five match strings) |
| 100010 | Multiple failed PAM/syslog logins from the same source IP | `if_sid` 5551 (default: 8x 5503 in 180s, `same_source_ip`). 5503 is PAM **failure**; 5501 is success | T1110 Brute Force | collector / anomaly auth excerpts | fired (8th failure in a session) |
| 100016 | Multiple failed SSH logins from the same source IP | `if_sid` 5712 (invalid-user burst) and 5763 (failed-password burst). "Failed password" is leaf 5760, not 5716 | T1110 Brute Force | SSH-specific companion | fired on both burst types |
| 100011 | Successful PAM/syslog login after a 100010 burst | `if_sid` 5501 (PAM session opened), `if_matched_sid` 100010. No `same_source_ip` (PAM success logs often lack `rhost`) | T1110 Brute Force, T1078 Valid Accounts | correlation after a PAM burst | fired |
| 100017 | Successful SSH login from a source that just tripped 100016 | `if_sid` 5715, `if_matched_sid` 100016, `same_source_ip` | T1110 Brute Force, T1078 Valid Accounts | SSH-specific companion | fired |
| 100012 | Successful PAM/syslog login between 00:00 and 05:00 (manager local time) | `if_sid` 5501, `time` | none — baseline-deviation, not a single ATT&CK technique | `anomaly-checks.sh` unusual-hours section | fired; PAM failures no longer trigger it |
| 100018 | Successful SSH login between 00:00 and 05:00 (manager local time) | `if_sid` 5715, `time` | none — same reason as 100012 | same | fired (non-root). Root success prefers 100013 |
| 100013 | Successful SSH login as `root` | `if_sid` 5715, `user` root | T1078 Valid Accounts | collector SSH-policy excerpts (`PermitRootLogin`) | fired |
| 100020 | File-integrity change under `/usr/bin`, `/usr/sbin`, `/bin`, or `/sbin` | `if_sid` 550 (FIM checksum-changed, plugin decoder) | none — a path change is not, by itself, one ATT&CK technique | original policy FIM example | loaded in logtest; **fired** on a live FIM event (mtime change on `/usr/bin/ls`) |
| 100021 | File-integrity change on `sshd_config` or sudoers paths | `if_sid` 550 | none — same reason as 100020 | collector reviews of SSH and sudo policy files | loaded in logtest; **fired** on a live FIM event (`sshd_config` content change) |

Default Wazuh already ships SSH and PAM correlation rules (5551, 5712, 5763, 40112, and others). 100010 and 100016 are **children** of those defaults so the EmpowerU-labeled alert is the leaf. If you see duplicate alerts you do not want, lower a level here or disable the overlapping default after review.

## Behavioral rules (`rules/eu_behavioral_rules.xml`)

Verified 2026-11-30: logtest rows on 4.14.10, 4.14.0, 4.13.1, 4.12.0, 4.10.1, and 4.8.2; FIM rows on a live 4.14.10 manager + agent.

| Rule ID | What it detects | Parent / correlation | MITRE ATT&CK | Data source | Verified |
|---|---|---|---|---|---|
| 100030 | Web server account started a shell or interpreter | `if_sid` 80700, `audit.key` `eu_websrv_exec`, raw `exe=` match | T1505.003, T1059.004 | auditd (`examples/audit-behavioral.rules`) | logtest fired; php-fpm negative silent |
| 100031 | Interpreter ran a script from `/tmp`, `/var/tmp`, `/dev/shm` (a1/a2) | `if_sid` 80700, 80792, 92600, 92601 | T1059 | auditd execve | logtest fired (perl, python, bash -x); `/usr/local/bin` negative silent |
| 100032 | Program executed from a temp directory | `if_sid` 80700, 80792, 92600; `audit.exe` | T1059 | auditd execve | logtest fired |
| 100033 | `sh -c` that pipes curl/wget or `base64 -d` into a shell (quoted or hex-encoded a2) | `if_sid` 80700, 80792, 92600 | T1059.004, T1105 | auditd execve | logtest fired (3 samples); curl-to-file negative silent |
| 100034 | New file with a ransom-note style name | `if_sid` 554 | T1486 | FIM | **fired** live |
| 100035 | 50 file modifications in 60 s on one agent | `if_matched_sid` 550, `same_location` | T1486 | FIM (realtime) | **fired** live; 20 changes did not fire |
| 100036 | 50 file deletions in 60 s on one agent | `if_matched_sid` 553, `same_location` | T1486, T1485 | FIM (realtime) | **fired** live |
| 100037 | 50 new files in 60 s on one agent | `if_matched_sid` 554, `same_location` | T1486 | FIM (realtime) | **fired** live |
| 100038 | Account, cron, systemd, loader, PAM, profile, `authorized_keys` file modified | `if_sid` 550 | T1098, T1543.002, T1053.003 | FIM | **fired** live (`/etc/passwd`, `authorized_keys`) |
| 100039 | New file in a persistence location | `if_sid` 554 | T1543.002, T1053.003, T1098.004 | FIM | **fired** live (`/etc/cron.d/`) |
| 100040 | Any `eu_behavior` scorer finding (schema `eu-behavior/1`) | `decoded_as` json | none | eu_behavior.py JSONL | logtest fired; other JSON silent |
| 100041 | Scorer: regular-interval connections (beacon) | `if_sid` 100040 | T1071, T1573 | eu_behavior.py | logtest fired |
| 100042 | Scorer: rare destination or unexpected port | `if_sid` 100040 | T1071 | eu_behavior.py | logtest fired |
| 100043 | Scorer: large transfer or connection volume | `if_sid` 100040 | T1048 | eu_behavior.py | logtest fired |
| 100044 | Scorer: rare or suspicious process lineage | `if_sid` 100040 | T1059 | eu_behavior.py | logtest fired |
| 100045 | Scorer: file-change burst or ransom-note names | `if_sid` 100040 | T1486 | eu_behavior.py | logtest fired |
| 100046 | Scorer: listener not in the baseline | `if_sid` 100040 | T1571 | eu_behavior.py | logtest fired |

## Decoders

`decoders/eu_ec_detect_decoders.xml` is optional. On 4.14.10 the built-in `json` decoder wins for collector JSON summaries; fields are still extracted. The table above does not depend on this decoder.
