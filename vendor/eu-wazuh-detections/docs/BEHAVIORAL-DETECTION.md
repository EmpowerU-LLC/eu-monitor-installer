# Behavioral detection — rules 100030-100046

`rules/eu_behavioral_rules.xml` adds rules that look at **behavior** (who
started what, from where, how many files changed in a short window, whether
a host talks to a destination at suspiciously regular intervals) rather than
a known malware fingerprint. Behavior-based rules can catch tools nobody has
written a signature for yet. They also fire on unusual but harmless activity,
so treat each alert as a lead to investigate.

**What is and is not claimed.** The rules fire on the synthetic samples in
`tests/samples/` (see the verification table). No detection rate or
false-positive rate has been measured on real traffic, and none is implied.
Thresholds are starting points, not tuned values.

## Signals covered

| Signal | Wazuh rules | Data source | Sigma |
|---|---|---|---|
| Web server spawning a shell or interpreter | 100030 | auditd, `eu_websrv_exec` key (euid of the web account) | `eu_100030` (Linux, `ParentImage`), `eu_win_webserver_spawns_shell` (Windows) |
| Office spawning a shell or script host | — (see below) | Windows Sysmon | `eu_win_office_spawns_shell` |
| Interpreter running a script from `/tmp`, `/var/tmp`, `/dev/shm` | 100031 | auditd execve | `eu_100031` |
| Program executed from a temp directory | 100032 | auditd execve | `eu_100032` |
| Download or base64 decode piped to a shell | 100033 | auditd execve (`sh -c`) | `eu_100033` |
| Ransom-note file names | 100034 | FIM (554 added) | `eu_100034` |
| Burst of file modifications / deletions / new files | 100035 / 100036 / 100037 | FIM (550 / 553 / 554), 50 events in 60 s on one agent | `eu_100035`-`eu_100037` (correlations) |
| Identity, scheduler, loader, service, `authorized_keys` changes | 100038 (modified), 100039 (added) | FIM | `eu_100038`, `eu_100039` |
| Beaconing, rare destinations, unexpected ports, volume, lineage rarity, file bursts, new listeners | 100040-100046 | JSON findings from `eu_behavior.py` (baseline + anomaly scorer) in [eu-ec-detect-community](https://github.com/EmpowerU-LLC/eu-ec-detect-community/blob/main/docs/BEHAVIORAL-DETECTION.md) | none (EmpowerU JSON is not a Sigma log source) |

## Why some signals use the scorer instead of a Wazuh rule

Wazuh rules see one event at a time, plus simple counting (`frequency`,
`timeframe`). That works for "50 file changes in 60 seconds". It does not
work for:

- **Beaconing.** Detecting regular intervals needs the gaps between many
  connections and their spread (coefficient of variation). Wazuh rules cannot
  compute that.
- **Rarity against a baseline.** "This process never talked to that address
  before" needs a learned history per host.

`eu_behavior.py` does those calculations on the host (read-only, stdlib
Python) and writes one JSON line per finding. Rules 100040-100046 turn those
lines into Wazuh alerts. The method and its limits are documented with the
scorer.

## Setup

1. **auditd** (100030-100033): load
   [`examples/audit-behavioral.rules`](../examples/audit-behavioral.rules) on
   the host after review, and read `/var/log/audit/audit.log` with
   `log_format` `audit` (snippet in
   [`examples/ossec-agent-snippets.conf`](../examples/ossec-agent-snippets.conf)).
   Logging every `execve` costs CPU and disk; measure on a test host first.
2. **FIM** (100034-100039): add realtime `<directories>` for the data you
   want to protect and for the persistence paths (same snippet file). Bursts
   only look like bursts when FIM runs realtime or whodata; a scheduled scan
   reports a day of changes at once.
3. **Scorer** (100040-100046): run `eu_behavior.py` on the host with
   `--wazuh-jsonl /var/lib/eu-behavior/eu_behavior.jsonl` and add the JSON
   `<localfile>` from the snippet file.
4. Copy `rules/eu_behavioral_rules.xml` next to `eu_ec_detect_rules.xml` on
   the manager and run `wazuh-logtest` with the samples before reloading.

## How the auditd rules work, and their limits

- auditd records the executing process, its uid/euid, and its arguments. It
  does **not** record the parent's name. 100030 therefore identifies "the web
  server" by its account (`-F euid=www-data` in the audit rule). A shell
  started by any other process running as that account also matches.
- auditd hex-encodes any argument that contains a space, and Wazuh's auditd
  decoder does not extract such an argument into `audit.execve.a2`. 100033
  therefore matches the raw log, including byte-aligned hex patterns for
  `curl `, `wget`, `|`, `sh`, and `base64`. Obfuscated commands (variables,
  `$IFS`, other encodings, a downloader other than curl or wget) are not
  covered.
- Executable names are matched in the raw `exe="..."` value. On 4.12.0 and
  older the decoder cuts `audit.exe` at the first `-`
  (`/usr/sbin/php-fpm8.3` became `/usr/sbin/php`); the negative sample
  `100030-neg-websrv-php.log` caught that during the version matrix.
- 100031 checks only arguments `a1` and `a2` (`python3 /tmp/x.py`,
  `bash -x /tmp/x.sh`). Default Wazuh rule 92601 already covers Python scripts
  in `/tmp`; 100031 is reachable under it and adds other interpreters and
  `/var/tmp`, `/dev/shm`.

## FIM burst rules, and their limits

- 100035-100037 count events with `frequency="50"` `timeframe="60"` and
  `<same_location />`, so the count is per agent.
- Rename-based ransomware shows up as deletions plus additions; in-place
  encryption shows up as modifications. Neither burst proves encryption:
  backups, package upgrades, `git checkout`, and file syncs do the same. Add
  `<ignore>` entries for directories that churn normally, and raise the
  threshold where needed.
- `wazuh-logtest` does not run the FIM decoder, so these rules are verified
  only by loading in the version matrix and by a live manager and agent run
  (table below).

## Windows

Windows Sysmon chains (Office or IIS spawning a shell) are provided as Sigma
rules only. `wazuh-logtest` reads stdin and cannot set the `EventChannel`
location that the Windows decoder requires, so a Wazuh rule for them could
not be fired here. Wazuh's default `0800-sysmon_id_1.xml` already includes
several Office child-process rules (for example 92047 and 92050). A tested
Windows Wazuh rule needs a live Windows agent with Sysmon and is a follow-up.

## Verification

| Rules | How verified | Result |
|---|---|---|
| 100030-100033 | `wazuh-logtest`, 11 synthetic auditd samples (7 positive, 4 negative) | pass on all six matrix images ([VERSION-MATRIX.md](VERSION-MATRIX.md)) |
| 100040-100046 | `wazuh-logtest`, 8 synthetic scorer JSON lines (7 positive, 1 negative) | pass on all six matrix images |
| 100034-100039 | load in every matrix image; live manager + agent (4.14.10), 2026-11-30 | all six fired; 20 changes in 60 s did not fire a burst rule (see below) |
| Sigma ports | `sigma check`, conversion to Splunk, ES\|QL, Lucene; synthetic events in `sigma/tests/behavioral_events.json` | `bash sigma/validate.sh` |

### Live FIM test (2026-11-30)

A throwaway `wazuh/wazuh-manager:4.14.10` and `wazuh/wazuh-agent:4.14.10`
pair (agent in the manager's network namespace, no published ports) ran
realtime FIM on `/srv/eutest`, `/etc/passwd`, `/etc/cron.d`,
`/etc/systemd/system`, and `/root/.ssh`. Actions in the agent container, and
the EmpowerU alerts that appeared in `alerts.json`:

| Action | Default alerts | EmpowerU alert |
|---|---|---|
| Append to 60 existing files | 59 × 550 | **100035** once (the 50th event within 60 s became the leaf) |
| Create `HOW_TO_DECRYPT.txt` and 60 `*.locked` files | 59 × 554 | **100034** (ransom note), **100037** once |
| Delete the 60 originals | 59 × 553 | **100036** once |
| Create `/etc/cron.d/eutest` | — | **100039** |
| Append to `/etc/passwd` and `/root/.ssh/authorized_keys` | — | **100038** twice |
| 65 s later, append to 20 files (negative check) | 20 × 550 | none |

The containers and volumes were removed after the test. This shows the rules
fire on the event shapes Wazuh 4.14.10 produces; it is not a measurement of
how often real ransomware would trigger them.
