# Behavioral baseline and anomaly scoring (`scripts/eu_behavior.py`)

Signature tools match things that have been seen before. Behavioral checks
ask a different question: *is this host doing something it does not normally
do?* That can surface unknown malware, rogue software, or misuse that has no
fingerprint yet. It also flags plenty of harmless change (a new deployment, a
new backup job), so every finding needs a human to look at it.

This page explains exactly what the scorer measures, how it decides, and what
it cannot do. **No detection or false-positive rate has been measured for
these methods or thresholds.** The tests in `tests/test_behavior.py` show the
logic behaves as described on synthetic data; they say nothing about how often
it will catch a real attack on your hosts.

## Safety properties

- **Read-only.** It reads `/proc` (process table, socket tables, open-socket
  links) and `stat()` metadata of files under the directories you list. It
  does not open network connections, scan anything, send signals, or change
  files outside `reports/behavior/`.
- **Private output.** `reports/behavior/` is created `700`; every file is
  written `600` atomically. A symlinked or foreign-owned report directory is
  refused (exit 2).
- **Redaction.** Command lines are redacted (password/token/key values, URLs
  with credentials, emails, IPv4 addresses, long hex and base64 strings) and
  truncated to 200 characters. Remote addresses are replaced by a keyed hash
  (`dest:<16 hex>`), keyed by a random per-install key in
  `reports/behavior/.dest-key` (`600`). The same address maps to the same
  token on that host, so baselines still work. `EU_BEHAVIOR_RAW_DEST=yes`
  keeps raw addresses (operator opt-in, for your own investigation).
- **Integrity.** The baseline gets a `.sha256` sidecar. `score` refuses a
  baseline whose checksum does not match, or that is a symlink or readable by
  others (exit 2). As with `anomaly-checks.sh`, someone with your account can
  rewrite both files; keep a copy off-host for higher assurance.
- **Idempotent.** Scoring the same inputs twice writes the same report files
  with the same content, and does not duplicate lines in the Wazuh JSONL file.
- **Root.** Not required. Without root, sockets owned by other users cannot
  be attributed to a process (they appear as `?`), and some `exe` links are
  unreadable. Run as root for complete results.

## What a snapshot contains

`snapshot` records, for one moment:

| Area | Recorded | Not recorded |
|---|---|---|
| Processes | lineage `grandparent>parent>process` (command names), executable path, redacted command line, static heuristic matches | PIDs (they change every boot), environment, memory |
| Listeners | protocol, local address, port, owning command | — |
| Outbound | owning command, pseudonymized remote address, remote port, protocol, count of established connections | payloads, DNS names, byte counts (sockets do not expose them) |
| Files | per watched directory: files whose mtime/ctime is within the last `EU_BEHAVIOR_WINDOW_MIN` minutes, top extensions, count of ransom-note style names | file contents or hashes |

Directories to watch come from `--watch DIR` (repeatable) or
`EU_BEHAVIOR_WATCH=/srv:/home`. The walk does not follow symlinks and stops at
`EU_BEHAVIOR_MAX_FILES` files per directory (default 200000); when it stops,
the report says the counts are lower bounds.

## Methods

Every finding includes a `method` field naming which of these produced it.

| Kind | Signal | Method | Default |
|---|---|---|---|
| `suspicious_lineage` | (a) process tree / command line | Static heuristics, independent of the baseline: web or app server parent (nginx, apache2, httpd, php-fpm, uwsgi, gunicorn, tomcat, java) started a shell or interpreter; executable in `/tmp`, `/var/tmp`, `/dev/shm`; executable deleted after start; interpreter whose script (first non-option argument) is in a temp directory; `curl`/`wget` or `base64 -d` piped into a shell | always on |
| `rare_lineage` | (a) | Rarity: the `parent>child` chain appeared in 0 of N baseline snapshots | needs N ≥ `EU_BEHAVIOR_MIN_SNAPSHOTS` (5) |
| `new_listener` | (b) / rogue software | Set difference against baseline listeners | always on |
| `rare_destination` | (b) | Rarity: (process, destination, port, protocol) appeared in 0 of N snapshots | N ≥ 5 |
| `unexpected_port` | (b) unexpected protocol | Process has outbound history but never used this port/protocol | N ≥ 5 |
| `connection_volume` | (b) high volume | z = (count − mean) / max(sd, 1.0) over the process's per-snapshot outbound counts; flag z ≥ `EU_BEHAVIOR_Z` (3.0) and count ≥ 5 | — |
| `file_change_burst` | (c) mass modification / encryption | z = (changed − mean) / max(sd, 1, 10% of mean) per watched directory; flag z ≥ 3.0 and changed ≥ `EU_BEHAVIOR_MIN_FILE_BURST` (20). Top extensions are shown so a new suffix (for example `.locked`) stands out | — |
| `ransom_note_name` | (c) ransom notes | File-name pattern (for example `HOW_TO_DECRYPT.txt`). Weak: names are trivial to change | always on |
| `beacon` | (b) C2-like beaconing | Group connection events by (process, destination, port, protocol). With ≥ `EU_BEHAVIOR_BEACON_MIN` (8) events, compute the gaps between them (gaps under 1 s are merged). Coefficient of variation CV = stdev / mean of the gaps. Flag CV ≤ `EU_BEHAVIOR_BEACON_MAX_CV` (0.15) with a mean gap between 5 s and 24 h. Score = 1 − CV / threshold. Pairs that were already periodic in the baseline's event files are suppressed | — |
| `large_transfer` | (b) large transfers | Bytes out per (process, destination, port): flag ≥ `EU_BEHAVIOR_LARGE_BYTES` (500 MiB), or a modified z-score 0.6745·(x − median)/MAD ≥ `EU_BEHAVIOR_ROBUST_Z` (3.5) across ≥ 5 destinations and ≥ 10 MiB | — |

The z-score floors stop a perfectly flat baseline (sd = 0) from turning a
change of one into an "infinite" deviation. The thresholds are conventional
starting points (3 standard deviations; Iglewicz and Hoaglin's 3.5 for the
modified z-score), not values tuned on EmpowerU data.

### Connection events (beacons and transfers)

Snapshots cannot see timing between connections, so beacon and transfer
scoring reads connection logs you already have, one JSON object per line:

- EmpowerU form: `{"ts": 1764500000.0, "proc": "updater", "dst": "198.51.100.20", "dport": 443, "proto": "tcp", "bytes_out": 300}` (`ts` may be epoch seconds or ISO 8601)
- Zeek `conn.log` in JSON: `ts`, `id.resp_h`, `id.resp_p`, `proto`, `orig_bytes` (process is unknown there and shows as `?`)

Destinations are pseudonymized with the same per-host key as snapshots.

## Commands

```bash
python3 scripts/eu_behavior.py snapshot [--watch DIR ...] [--proc-root /proc]
python3 scripts/eu_behavior.py baseline SNAPSHOT.json ... [--events conn.jsonl ...]
python3 scripts/eu_behavior.py score [SNAPSHOT.json] [--events conn.jsonl ...] [--baseline FILE] [--wazuh-jsonl FILE]
python3 scripts/eu_behavior.py beacon conn.jsonl ... [--wazuh-jsonl FILE]
```

Global options: `--reports DIR` (default `reports/behavior`), `--host LABEL`
(default: short hostname). Baselines are per host; scoring a snapshot from a
different host is refused.

Build the baseline from snapshots spread across normal operation (different
times of day and days of the week). Rarity findings stay off until the
baseline has at least five snapshots; with fewer, the report says so.

Reviewed exceptions for the static heuristics go in
`EU_BEHAVIOR_ALLOW_REGEX`, matched against `"<lineage> <exe> <redacted cmd>"`.
The report notes how many matches were suppressed. Keep the expression narrow
(anchor it to the full lineage and executable).

Exit codes: **0** no findings, **1** findings, **2** usage, unsafe path, or
baseline integrity failure, **3** operational failure (no report published).

## Sending findings to Wazuh

`--wazuh-jsonl FILE` (or `EU_BEHAVIOR_WAZUH_JSONL`) appends one line per
finding:

```json
{"eu_behavior":{"host":"web01","kind":"beacon","method":"interval regularity: CV = stdev/mean of inter-connection gaps","observed_at":"2026-11-30T07:00:00Z","schema":"eu-behavior/1","score":0.8,"severity":"high","subject":"proc:implant","target":"dest:7f3a9c21e0b4d5aa:443/tcp"}}
```

The file is append-only (Wazuh's log collector tails it) and is created
`600`. Ship it with a `<localfile>` of `log_format` `json`. Rules 100040-100046
in [eu-wazuh-detections](https://github.com/EmpowerU-LLC/eu-wazuh-detections)
(`rules/eu_behavioral_rules.xml`) turn these lines into alerts.

## Limits (read before relying on it)

- **Baseline poisoning.** If the host is already compromised when you build
  the baseline, the attacker's activity becomes "normal". Static heuristics
  still apply; rarity and z-scores do not.
- **Snapshots miss short-lived activity.** A process or connection that starts
  and ends between snapshots is not seen. Use auditd/Sysmon with the Wazuh
  rules for per-event coverage; use this scorer for what persists.
- **Command names can be spoofed.** Lineage uses the kernel `comm` value,
  which a process can set. The executable path is harder to fake and is shown
  alongside.
- **Beacon scoring needs connection logs** and is defeated by large random
  jitter. Legitimate periodic traffic (update checks, NTP, monitoring agents,
  backups) looks the same; include it in the baseline's `--events` so it is
  suppressed, and review the rest.
- **File-change counts use mtime/ctime**, which can be altered, and a
  scheduled snapshot sees a burst only if it falls inside the window.
  Wazuh FIM in realtime/whodata mode (rules 100034-100037) is the better
  real-time signal; the scorer is a second opinion.
- **Linux only** (`/proc`). No Windows or macOS collection.
- **No machine learning.** These are simple, explainable statistics. That is
  deliberate: every finding can be traced to a count and a threshold.
