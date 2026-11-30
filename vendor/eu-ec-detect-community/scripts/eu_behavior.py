#!/usr/bin/env python3
"""EmpowerU behavioral baseline and anomaly scorer (read-only, stdlib only).

Learns what is normal on ONE host from repeated read-only snapshots, then
flags deviations. It is a triage aid, not a verdict: every finding says which
method produced it, and none of the thresholds come with a measured detection
or false-positive rate. See docs/BEHAVIORAL-DETECTION.md.

Commands
  snapshot   Read /proc (process lineage, listening and established sockets)
             and count recently changed files under EU_BEHAVIOR_WATCH dirs.
  baseline   Build a baseline from several snapshots (and, optionally,
             connection-event files, to learn known periodic traffic).
  score      Compare one snapshot (and/or connection events) to the baseline.
  beacon     Score connection events only (interval regularity, transfers).

Safety
  * Read-only. Reads /proc and file metadata (stat) under the directories you
    list. No network connections, scanning, process control, or file changes
    outside reports/behavior/.
  * reports/behavior/ is created 700; every file is written 600, atomically.
  * Remote addresses are pseudonymized with a per-host random key
    (reports/behavior/.dest-key, 600) unless EU_BEHAVIOR_RAW_DEST=yes.
    Command lines are redacted (secrets, emails, IPs, long hex/base64).
  * Idempotent: the same inputs produce the same report file and content.

Exit status: 0 no findings, 1 findings, 2 usage/baseline-integrity problem,
3 operational failure.
"""
import argparse
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import socket
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "eu-behavior/1"
ROOT = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------- settings

def die(msg, code=2):
    """Usage, unsafe-path, and integrity problems exit 2 (1 means findings)."""
    print(f"[behavior] ERROR: {msg}", file=sys.stderr)
    sys.exit(code)


def env_float(name, default):
    raw = os.environ.get(name, "")
    if raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        die(f"{name} must be a number (got {raw!r})")


def env_int(name, default):
    return int(env_float(name, default))


def settings():
    return {
        "z": env_float("EU_BEHAVIOR_Z", 3.0),
        "min_snapshots": env_int("EU_BEHAVIOR_MIN_SNAPSHOTS", 5),
        "min_file_burst": env_int("EU_BEHAVIOR_MIN_FILE_BURST", 20),
        "window_min": env_int("EU_BEHAVIOR_WINDOW_MIN", 60),
        "max_files": env_int("EU_BEHAVIOR_MAX_FILES", 200000),
        "beacon_min": env_int("EU_BEHAVIOR_BEACON_MIN", 8),
        "beacon_max_cv": env_float("EU_BEHAVIOR_BEACON_MAX_CV", 0.15),
        "beacon_min_interval": env_float("EU_BEHAVIOR_BEACON_MIN_INTERVAL", 5.0),
        "beacon_max_interval": env_float("EU_BEHAVIOR_BEACON_MAX_INTERVAL", 86400.0),
        "large_bytes": env_int("EU_BEHAVIOR_LARGE_BYTES", 500 * 1024 * 1024),
        "large_min_bytes": env_int("EU_BEHAVIOR_LARGE_MIN_BYTES", 10 * 1024 * 1024),
        "robust_z": env_float("EU_BEHAVIOR_ROBUST_Z", 3.5),
        "allow_regex": allow_regex(),
    }


def allow_regex():
    """EU_BEHAVIOR_ALLOW_REGEX: reviewed exceptions for the static heuristics,
    matched against "<lineage> <exe> <redacted cmd>". Empty means none."""
    raw = os.environ.get("EU_BEHAVIOR_ALLOW_REGEX", "")
    if raw:
        try:
            re.compile(raw)
        except re.error:
            die("EU_BEHAVIOR_ALLOW_REGEX is not a valid regular expression")
    return raw

# ------------------------------------------------------- private file I/O

def reports_dir(base=None):
    """reports/behavior, created 700; refuse symlinks or foreign owners."""
    d = Path(base) if base else ROOT / "reports" / "behavior"
    for p in (d.parent, d):
        if p.is_symlink() or (p.exists() and (not p.is_dir() or p.stat().st_uid != os.getuid())):
            die(f"{p} must be a real directory owned by you")
        if not p.exists():
            p.mkdir(mode=0o700)
        os.chmod(p, 0o700)
    return d


def write_private(path, text):
    """Atomic write with mode 600. Never follows a symlink at the target."""
    path = Path(path)
    if path.is_symlink():
        die(f"refusing to write through symlink {path}")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def dumps(obj):
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

# ---------------------------------------------------------- redaction

_REDACT = [
    (re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key|apikey|auth|bearer|credential|session|cookie)(\s*[=:]\s*|\s+)(\S+)"), r"\1\2REDACTED"),
    (re.compile(r"(?i)(?<!\S)(--password|--passwd)(=|\s+)(\S+)"), r"\1\2REDACTED"),
    (re.compile(r"(?i)((?:mysql|mariadb)\S*\s(?:.*\s)?)-p(\S+)"), r"\1-pREDACTED"),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/@\s]+@"), r"\1REDACTED@"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "EMAIL_REDACTED"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "IP_REDACTED"),
    (re.compile(r"\b[0-9A-Fa-f]{32,}\b"), "HEX_REDACTED"),
    (re.compile(r"(ghp_|gho_|ghs_|github_pat_|sk_live_|sk_test_|xox[baprs]-|AKIA)[A-Za-z0-9_-]{8,}"), "TOKEN_REDACTED"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "JWT_REDACTED"),
    (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), "BASE64_REDACTED"),
]


def redact(text, limit=200):
    out = text
    for rx, repl in _REDACT:
        out = rx.sub(repl, out)
    return out[:limit]


class DestPseudonymizer:
    """Keyed hash of remote addresses so baselines can be compared without
    storing raw IPs. The key is random per install, never hardcoded."""

    def __init__(self, rdir, raw=False):
        self.raw = raw
        self.key = b""
        if not raw:
            kp = Path(rdir) / ".dest-key"
            if kp.is_symlink():
                die(f"{kp} is a symlink")
            if not kp.exists():
                write_private(kp, os.urandom(32).hex() + "\n")
            if kp.stat().st_mode & 0o077:
                die(f"{kp} must be mode 600")
            self.key = bytes.fromhex(kp.read_text(encoding="utf-8").strip())

    def __call__(self, addr):
        if self.raw or not addr:
            return addr
        return "dest:" + hmac.new(self.key, addr.encode(), hashlib.sha256).hexdigest()[:16]

# ----------------------------------------------------------- /proc parsing

def _read(path, binary=False):
    try:
        with open(path, "rb") as fh:
            data = fh.read()
        return data if binary else data.decode("utf-8", "replace")
    except OSError:
        return None


def read_processes(proc_root):
    procs = {}
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        base = os.path.join(proc_root, entry)
        stat = _read(os.path.join(base, "stat"))
        if not stat or ")" not in stat:
            continue
        comm = stat[stat.index("(") + 1:stat.rindex(")")]
        rest = stat[stat.rindex(")") + 2:].split()
        ppid = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 0
        try:
            exe = os.readlink(os.path.join(base, "exe"))
        except OSError:
            exe = ""
        raw = _read(os.path.join(base, "cmdline"), binary=True) or b""
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        cmd = " ".join(argv)
        inodes = set()
        fd_dir = os.path.join(base, "fd")
        try:
            for fd in os.listdir(fd_dir):
                try:
                    tgt = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                m = re.fullmatch(r"socket:\[(\d+)\]", tgt)
                if m:
                    inodes.add(m.group(1))
        except OSError:
            pass  # other users' fds are unreadable without root; best effort
        procs[int(entry)] = {"comm": comm, "ppid": ppid, "exe": exe, "cmd": cmd, "argv": argv, "inodes": inodes}
    return procs


def lineage(procs, pid, depth=3):
    chain, seen = [], set()
    while pid in procs and len(chain) < depth and pid not in seen:
        seen.add(pid)
        chain.append(procs[pid]["comm"])
        pid = procs[pid]["ppid"]
    return list(reversed(chain))


def _hex_addr(h):
    ip_hex, port_hex = h.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        ip = ipaddress.IPv4Address(raw[::-1])
    else:
        words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
        ip = ipaddress.IPv6Address(b"".join(words))
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
    return ip, port


def read_sockets(proc_root):
    socks = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        text = _read(os.path.join(proc_root, "net", proto))
        if not text:
            continue
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) < 10:
                continue
            try:
                lip, lport = _hex_addr(f[1])
                rip, rport = _hex_addr(f[2])
            except (ValueError, IndexError):
                continue
            socks.append({"proto": proto.rstrip("6"), "lip": lip, "lport": lport,
                          "rip": rip, "rport": rport, "state": f[3], "inode": f[9]})
    return socks

# --------------------------------------------------------------- heuristics

WEB_PARENTS = re.compile(r"^(nginx|apache2|httpd|lighttpd|caddy|php-fpm.*|php-cgi.*|uwsgi|gunicorn|tomcat.*|java)$")
SHELLS = re.compile(r"^(sh|bash|dash|zsh|ksh|python[0-9.]*|perl|ruby|nc|ncat|socat|busybox)$")
INTERPRETERS = re.compile(r"^(sh|bash|dash|zsh|ksh|python[0-9.]*|perl|ruby|php[0-9.]*|node|lua[0-9.]*)$")
TMP_PATH = re.compile(r"^/(tmp|var/tmp|dev/shm)/")
PIPE_SHELL = re.compile(r"(curl|wget)\s[^|]*\|\s*(sudo\s+)?(ba|da|z)?sh(\s|$)|base64\s+(-d|--decode)[^|]*\|\s*(ba|da|z)?sh(\s|$)")
RANSOM_NOTE = re.compile(r"(?i)(readme[-_ ]?(to|for)?[-_ ]?decrypt|how[-_ ]?to[-_ ]?(decrypt|recover|restore)|decrypt[-_ ]?(instructions|files)|restore[-_ ]?(my|your)?[-_ ]?files|recovery[-_ ]?instructions|_readme|ransom)[^/]*\.(txt|html?|hta|rtf)$")


def script_arg(argv):
    """The script an interpreter runs: the first argument after argv[0] that
    is not an option. None for "-c <code>", "-m <module>", or "-e <code>"
    (inline code, not a script file)."""
    for a in argv[1:]:
        if a in ("-c", "-m", "-e", "-E", "--command"):
            return None
        if not a.startswith("-"):
            return a
    return None


def suspicious_reasons(p):
    """Static lineage/command-line heuristics. Independent of the baseline."""
    reasons = []
    chain = p["lineage"]
    comm = chain[-1] if chain else ""
    parent = chain[-2] if len(chain) > 1 else ""
    exe_base = os.path.basename(p["exe"].replace(" (deleted)", ""))
    if WEB_PARENTS.match(parent) and (SHELLS.match(comm) or SHELLS.match(exe_base)):
        reasons.append("web/app server parent started a shell or interpreter")
    if re.match(r"^/(tmp|var/tmp|dev/shm)/", p["exe"]):
        reasons.append("executable is in a temp directory")
    if p["exe"].endswith(" (deleted)"):
        reasons.append("executable was deleted after start")
    if INTERPRETERS.match(comm) or INTERPRETERS.match(exe_base):
        script = script_arg(p.get("argv", []))
        if script and TMP_PATH.match(script):
            reasons.append("interpreter running a script from a temp directory")
    if PIPE_SHELL.search(p["cmd_raw"]):
        reasons.append("download or base64 decode piped to a shell")
    return reasons

# --------------------------------------------------------------- snapshot

def count_file_changes(dirs, window_min, max_files, now):
    cutoff = now - window_min * 60
    out = {}
    for d in dirs:
        changed = examined = notes = 0
        truncated = False
        exts = {}
        for top, subdirs, files in os.walk(d, followlinks=False):
            for name in files:
                examined += 1
                if examined > max_files:
                    truncated = True
                    break
                try:
                    st = os.lstat(os.path.join(top, name))
                except OSError:
                    continue
                if max(st.st_mtime, st.st_ctime) >= cutoff:
                    changed += 1
                    ext = os.path.splitext(name)[1].lower()[:12] or "(none)"
                    exts[ext] = exts.get(ext, 0) + 1
                    if RANSOM_NOTE.search(name):
                        notes += 1
            if truncated:
                break
        top_exts = dict(sorted(exts.items(), key=lambda kv: (-kv[1], kv[0]))[:5])
        out[d] = {"changed": changed, "examined": min(examined, max_files), "truncated": truncated,
                  "ransom_note_names": notes, "top_extensions": top_exts}
    return out


def take_snapshot(proc_root, watch, cfg, pseudo, host, now):
    procs = read_processes(proc_root)
    socks = read_sockets(proc_root)
    inode_owner = {}
    for pid, p in procs.items():
        for ino in p["inodes"]:
            inode_owner.setdefault(ino, p["comm"])
    plist = []
    for pid in sorted(procs):
        p = procs[pid]
        rec = {"lineage": lineage(procs, pid), "exe": p["exe"], "cmd_raw": p["cmd"], "argv": p["argv"]}
        reasons = suspicious_reasons(rec)
        plist.append({"lineage": ">".join(rec["lineage"]), "exe": p["exe"],
                      "cmd": redact(p["cmd"]), "suspicious": reasons})
    listen_ports = {(s["proto"], s["lport"]) for s in socks if s["state"] == "0A" or (s["proto"] == "udp" and s["rport"] == 0)}
    listeners, outbound = set(), {}
    for s in socks:
        owner = inode_owner.get(s["inode"], "?")
        if s["state"] == "0A" or (s["proto"] == "udp" and s["rport"] == 0 and s["state"] == "07"):
            listeners.add((s["proto"], str(s["lip"]), s["lport"], owner))
            continue
        if s["proto"] == "tcp" and s["state"] != "01":
            continue  # only ESTABLISHED tcp
        if s["rip"].is_loopback or s["rport"] == 0 or (s["proto"], s["lport"]) in listen_ports:
            continue  # loopback or inbound to a local listener
        key = (owner, pseudo(str(s["rip"])), s["rport"], s["proto"])
        outbound[key] = outbound.get(key, 0) + 1
    return {
        "schema": SCHEMA, "kind": "snapshot", "host": host,
        "taken_at": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dest_pseudonymized": not pseudo.raw,
        "processes": plist,
        "listeners": [{"proto": a, "addr": b, "port": c, "proc": d} for a, b, c, d in sorted(listeners)],
        "outbound": [{"proc": a, "dest": b, "port": c, "proto": d, "count": n}
                     for (a, b, c, d), n in sorted(outbound.items())],
        "file_changes": count_file_changes(watch, cfg["window_min"], cfg["max_files"], now),
    }

# ---------------------------------------------------------- connection events

def _ts(v):
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def load_events(paths, pseudo):
    """JSONL connection events. Accepts the EmpowerU form
    {"ts","proc","dst","dport","proto","bytes_out"} or Zeek conn.log JSON
    {"ts","id.resp_h","id.resp_p","proto","orig_bytes"}."""
    events = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    e = json.loads(line)
                    dst = e.get("dst", e.get("id.resp_h"))
                    port = int(e.get("dport", e.get("id.resp_p", 0)) or 0)
                    events.append({
                        "ts": _ts(e["ts"]),
                        "proc": str(e.get("proc", "?"))[:64],
                        "dst": dst if str(dst).startswith("dest:") else pseudo(str(dst)),
                        "dport": port,
                        "proto": str(e.get("proto", "tcp")).lower(),
                        "bytes_out": int(e.get("bytes_out", e.get("orig_bytes", 0)) or 0),
                    })
                except (ValueError, KeyError, TypeError) as exc:
                    die(f"{path}:{n}: bad event ({exc.__class__.__name__})")
    return events


def beacon_stats(times, cfg):
    times = sorted(times)
    gaps = [b - a for a, b in zip(times, times[1:]) if b - a >= 1.0]
    if len(gaps) + 1 < cfg["beacon_min"]:
        return None
    mean = statistics.fmean(gaps)
    sd = statistics.pstdev(gaps)
    cv = sd / mean if mean > 0 else math.inf
    med = statistics.median(gaps)
    mad = statistics.median([abs(g - med) for g in gaps])
    return {"count": len(gaps) + 1, "mean_interval_s": round(mean, 2), "median_interval_s": round(med, 2),
            "stdev_s": round(sd, 2), "cv": round(cv, 4), "mad_s": round(mad, 2)}


def periodic_pairs(events, cfg):
    groups = {}
    for e in events:
        groups.setdefault((e["proc"], e["dst"], e["dport"], e["proto"]), []).append(e["ts"])
    found = {}
    for key, times in groups.items():
        st = beacon_stats(times, cfg)
        if st and st["cv"] <= cfg["beacon_max_cv"] and cfg["beacon_min_interval"] <= st["mean_interval_s"] <= cfg["beacon_max_interval"]:
            found[key] = st
    return found


def robust_z(values, x):
    """Modified z-score (Iglewicz and Hoaglin): 0.6745 * (x - median) / MAD."""
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    if mad == 0:
        return math.inf if x > med else 0.0
    return 0.6745 * (x - med) / mad


def score_events(events, cfg, known_periodic=()):
    findings = []
    known = {tuple(k) for k in known_periodic}
    for key, st in sorted(periodic_pairs(events, cfg).items()):
        proc, dst, port, proto = key
        if key in known:
            continue  # periodic in the baseline too (update checks, NTP, agents)
        score = round(1.0 - st["cv"] / cfg["beacon_max_cv"], 3) if cfg["beacon_max_cv"] > 0 else 1.0
        findings.append(finding("beacon", "high" if st["count"] >= 2 * cfg["beacon_min"] else "medium",
                                max(score, 0.0), f"proc:{proc}", f"{dst}:{port}/{proto}",
                                f"{st['count']} connections, mean interval {st['mean_interval_s']} s, "
                                f"coefficient of variation {st['cv']} (threshold {cfg['beacon_max_cv']})",
                                "interval regularity: CV = stdev/mean of inter-connection gaps", st))
    totals = {}
    for e in events:
        k = (e["proc"], e["dst"], e["dport"], e["proto"])
        totals[k] = totals.get(k, 0) + e["bytes_out"]
    vals = list(totals.values())
    for k, b in sorted(totals.items()):
        reasons = []
        if b >= cfg["large_bytes"]:
            reasons.append(f">= absolute threshold {cfg['large_bytes']} bytes")
        if len(vals) >= 5 and b >= cfg["large_min_bytes"]:
            rz = robust_z(vals, b)
            if rz >= cfg["robust_z"]:
                reasons.append(f"modified z-score {('inf' if math.isinf(rz) else round(rz, 2))} across {len(vals)} destinations")
        if reasons:
            findings.append(finding("large_transfer", "high", float(b), f"proc:{k[0]}", f"{k[1]}:{k[2]}/{k[3]}",
                                    f"{b} bytes out; " + "; ".join(reasons),
                                    "absolute byte threshold and/or modified z-score (median/MAD)", {"bytes_out": b}))
    return findings

# ---------------------------------------------------------- baseline/score

def finding(kind, severity, score, subject, target, detail, method, extra=None):
    f = {"kind": kind, "severity": severity, "score": round(float(score), 3) if not math.isinf(score) else 999.0,
         "subject": subject, "target": target, "detail": detail, "method": method}
    if extra:
        f["evidence"] = extra
    return f


def build_baseline(snaps, events, cfg, host):
    n = len(snaps)
    lin, exes, listen, outb, ports, files, per_snap = {}, {}, {}, {}, {}, {}, []
    for s in snaps:
        if s.get("schema") != SCHEMA or s.get("kind") != "snapshot":
            die("not an eu-behavior snapshot")
        if s.get("host") != host:
            die(f"snapshot host {s.get('host')!r} != {host!r}; baselines are per host")
        for k in {p["lineage"] for p in s["processes"]}:
            lin[k] = lin.get(k, 0) + 1
        for k in {p["exe"] for p in s["processes"] if p["exe"]}:
            exes[k] = exes.get(k, 0) + 1
        for k in {f"{l['proto']} {l['addr']}:{l['port']}" for l in s["listeners"]}:
            listen[k] = listen.get(k, 0) + 1
        per_proc = {}
        for o in s["outbound"]:
            k = f"{o['proc']}|{o['dest']}|{o['port']}|{o['proto']}"
            outb[k] = outb.get(k, 0) + 1
            ports.setdefault(o["proc"], set()).add(f"{o['port']}/{o['proto']}")
            per_proc[o["proc"]] = per_proc.get(o["proc"], 0) + o["count"]
        per_snap.append(per_proc)
        for d, v in s["file_changes"].items():
            files.setdefault(d, []).append(v["changed"])
    procs = sorted({p for snap in per_snap for p in snap})
    conn_counts = {p: [snap.get(p, 0) for snap in per_snap] for p in procs}
    return {
        "schema": SCHEMA, "kind": "baseline", "host": host, "snapshots": n,
        "lineage": dict(sorted(lin.items())), "exe": dict(sorted(exes.items())),
        "listeners": dict(sorted(listen.items())), "outbound": dict(sorted(outb.items())),
        "proc_ports": {k: sorted(v) for k, v in sorted(ports.items())},
        "proc_conn_counts": dict(sorted(conn_counts.items())),
        "file_changes": dict(sorted(files.items())),
        "known_periodic": sorted([list(k) for k in periodic_pairs(events, cfg)]),
        "settings": cfg,
    }


def mean_sd(series):
    m = statistics.fmean(series) if series else 0.0
    sd = statistics.pstdev(series) if len(series) > 1 else 0.0
    return m, sd


def score_snapshot(snap, base, cfg):
    findings, notes = [], []
    n = base["snapshots"]
    if n < cfg["min_snapshots"]:
        notes.append(f"baseline has {n} snapshots (< {cfg['min_snapshots']}); rarity findings suppressed, "
                     "static heuristics and z-scores still reported")
    rarity_ok = n >= cfg["min_snapshots"]
    seen_lin = set()
    allow = re.compile(cfg["allow_regex"]) if cfg["allow_regex"] else None
    allowed = 0
    for p in snap["processes"]:
        if p["suspicious"] and allow and allow.search(f"{p['lineage']} {p['exe']} {p['cmd']}"):
            allowed += 1
        elif p["suspicious"]:
            findings.append(finding("suspicious_lineage", "high", 1.0, p["lineage"], p["exe"] or "-",
                                    "; ".join(p["suspicious"]) + f" (cmd: {p['cmd']})",
                                    "static lineage/command-line heuristic"))
        if rarity_ok and p["lineage"] not in base["lineage"] and p["lineage"] not in seen_lin:
            seen_lin.add(p["lineage"])
            findings.append(finding("rare_lineage", "medium", 1.0, p["lineage"], p["exe"] or "-",
                                    f"parent>child chain not seen in {n} baseline snapshots",
                                    "rarity: seen in 0 of N baseline snapshots"))
    if allowed:
        notes.append(f"{allowed} heuristic match(es) suppressed by EU_BEHAVIOR_ALLOW_REGEX")
    for l in snap["listeners"]:
        k = f"{l['proto']} {l['addr']}:{l['port']}"
        if k not in base["listeners"]:
            findings.append(finding("new_listener", "medium", 1.0, f"{k} ({l['proc']})", "-",
                                    f"listening socket not in {n} baseline snapshots",
                                    "set difference against baseline listeners"))
    per_proc = {}
    for o in snap["outbound"]:
        per_proc[o["proc"]] = per_proc.get(o["proc"], 0) + o["count"]
        k = f"{o['proc']}|{o['dest']}|{o['port']}|{o['proto']}"
        if not rarity_ok or k in base["outbound"]:
            continue
        known_ports = base["proc_ports"].get(o["proc"])
        pp = f"{o['port']}/{o['proto']}"
        if known_ports and pp not in known_ports:
            findings.append(finding("unexpected_port", "medium", 1.0, f"proc:{o['proc']}", f"{o['dest']}:{pp}",
                                    f"process never used {pp} in the baseline (known: {', '.join(known_ports)})",
                                    "rarity: port/protocol unseen for this process"))
        else:
            findings.append(finding("rare_destination", "low" if known_ports else "medium", 1.0,
                                    f"proc:{o['proc']}", f"{o['dest']}:{pp}",
                                    "destination not seen for this process in the baseline"
                                    + ("" if known_ports else " (process had no outbound history)"),
                                    "rarity: (process, destination, port) seen in 0 of N snapshots"))
    for proc, count in sorted(per_proc.items()):
        series = base["proc_conn_counts"].get(proc, [0] * n)
        m, sd = mean_sd(series)
        sd_floor = max(sd, 1.0)
        z = (count - m) / sd_floor
        if z >= cfg["z"] and count >= 5:
            findings.append(finding("connection_volume", "medium", z, f"proc:{proc}", "-",
                                    f"{count} established outbound connections vs baseline mean {m:.1f} (sd {sd:.1f})",
                                    "z-score with sd floored at 1.0"))
    for d, v in snap["file_changes"].items():
        if v["ransom_note_names"]:
            findings.append(finding("ransom_note_name", "high", float(v["ransom_note_names"]), d, "-",
                                    f"{v['ransom_note_names']} recently changed file(s) with ransom-note style names",
                                    "filename pattern (weak, renamable signal)"))
        series = base["file_changes"].get(d)
        if not series:
            notes.append(f"no baseline for watched directory {d}")
            continue
        m, sd = mean_sd(series)
        sd_floor = max(sd, 1.0, 0.1 * m)
        z = (v["changed"] - m) / sd_floor
        if z >= cfg["z"] and v["changed"] >= cfg["min_file_burst"]:
            findings.append(finding("file_change_burst", "high", z, d, "-",
                                    f"{v['changed']} files changed in the last {cfg['window_min']} min vs baseline mean "
                                    f"{m:.1f} (sd {sd:.1f}); top extensions {v['top_extensions']}",
                                    "z-score with sd floored at max(1, 10% of mean)"))
        if v["truncated"]:
            notes.append(f"{d}: walk stopped at EU_BEHAVIOR_MAX_FILES; counts are lower bounds")
    return findings, notes

# ------------------------------------------------------------------ CLI

def host_name():
    h = re.sub(r"[^A-Za-z0-9._-]", "", socket.gethostname().split(".")[0])[:64]
    return h or "INVALID_HOST"


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        die(f"cannot read {path}: {exc.__class__.__name__}")


def load_baseline(path):
    path = Path(path)
    side = Path(str(path) + ".sha256")
    for p in (path, side):
        if p.is_symlink():
            print(f"[behavior] ERROR: {p} is a symlink", file=sys.stderr)
            sys.exit(2)
        if p.exists() and p.stat().st_mode & 0o077:
            print(f"[behavior] ERROR: {p} must be mode 600 or 400", file=sys.stderr)
            sys.exit(2)
    if not path.exists():
        print(f"[behavior] ERROR: no baseline at {path}; run 'baseline' first", file=sys.stderr)
        sys.exit(2)
    if not side.exists() or side.read_text(encoding="utf-8").split()[0] != sha256_file(path):
        print(f"[behavior] ERROR: baseline integrity check failed ({side}); treat as possible tampering", file=sys.stderr)
        sys.exit(2)
    return load_json(path)


def wazuh_lines(findings, host, observed_at):
    out = []
    for f in findings:
        rec = {"schema": SCHEMA, "host": host, "observed_at": observed_at}
        rec.update({k: f[k] for k in ("kind", "severity", "score", "subject", "target", "method")})
        out.append(json.dumps({"eu_behavior": rec}, sort_keys=True, separators=(",", ":")))
    return "\n".join(out) + ("\n" if out else "")


def text_report(rep):
    lines = [f"# eu-behavior report for {rep['host']}", f"# input: {rep['input']}",
             f"# baseline snapshots: {rep['baseline_snapshots']}", "# Findings are deviations, not verdicts.", ""]
    for n in rep["notes"]:
        lines.append(f"NOTE: {n}")
    if rep["notes"]:
        lines.append("")
    if not rep["findings"]:
        lines.append("No findings.")
    for f in rep["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['kind']}: {f['subject']} -> {f['target']}")
        lines.append(f"    {f['detail']}")
        lines.append(f"    method: {f['method']}")
    return "\n".join(lines) + "\n"


def append_wazuh(path, new):
    """Append-only (Wazuh logcollector tails this file; rewriting it would
    re-send old lines). Lines already in the file are skipped, so re-running
    the same score is idempotent. Created 600; never follows a symlink."""
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        st = os.fstat(fh.fileno())
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            die(f"{path} must be owned by you with mode 600")
        fh.seek(0)
        have = set(fh.read().splitlines())
        fh.write("".join(l + "\n" for l in new.splitlines() if l not in have))


def emit(rep, rdir, stem, wazuh_path):
    js = write_private(rdir / f"score-{stem}.json", dumps(rep))
    tx = write_private(rdir / f"score-{stem}.txt", text_report(rep))
    if wazuh_path:
        append_wazuh(Path(wazuh_path), wazuh_lines(rep["findings"], rep["host"], rep["observed_at"]))
    print(f"[behavior] wrote {js} and {tx}")
    print(f"[behavior] {len(rep['findings'])} finding(s)")
    return 1 if rep["findings"] else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reports", help="report directory (default reports/behavior)")
    ap.add_argument("--host", help="host label (default: short hostname)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("snapshot")
    sp.add_argument("--proc-root", default="/proc")
    sp.add_argument("--watch", action="append", default=None, help="directory to count file changes in (repeatable)")
    sp.add_argument("--now", type=float, help=argparse.SUPPRESS)
    bp = sub.add_parser("baseline")
    bp.add_argument("snapshots", nargs="+")
    bp.add_argument("--events", action="append", default=[])
    cp = sub.add_parser("score")
    cp.add_argument("snapshot", nargs="?")
    cp.add_argument("--baseline")
    cp.add_argument("--events", action="append", default=[])
    cp.add_argument("--wazuh-jsonl", default=os.environ.get("EU_BEHAVIOR_WAZUH_JSONL", ""))
    ep = sub.add_parser("beacon")
    ep.add_argument("events", nargs="+")
    ep.add_argument("--wazuh-jsonl", default=os.environ.get("EU_BEHAVIOR_WAZUH_JSONL", ""))
    args = ap.parse_args(argv)

    cfg = settings()
    rdir = reports_dir(args.reports)
    host = re.sub(r"[^A-Za-z0-9._-]", "", args.host or "")[:64] or host_name()
    pseudo = DestPseudonymizer(rdir, raw=os.environ.get("EU_BEHAVIOR_RAW_DEST", "") == "yes")

    if args.cmd == "snapshot":
        watch = args.watch if args.watch is not None else [w for w in os.environ.get("EU_BEHAVIOR_WATCH", "").split(":") if w]
        for w in watch:
            if not os.path.isdir(w):
                print(f"[behavior] ERROR: watch path {w} is not a directory", file=sys.stderr)
                return 2
        now = args.now if args.now is not None else time.time()
        snap = take_snapshot(args.proc_root, watch, cfg, pseudo, host, now)
        sdir = rdir / "snapshots"
        if not sdir.exists():
            sdir.mkdir(mode=0o700)
        os.chmod(sdir, 0o700)
        stamp = snap["taken_at"].replace(":", "").replace("-", "")
        path = write_private(sdir / f"snapshot-{host}-{stamp}.json", dumps(snap))
        print(f"[behavior] wrote {path}")
        return 0

    if args.cmd == "baseline":
        snaps = [load_json(p) for p in args.snapshots]
        events = load_events(args.events, pseudo)
        base = build_baseline(snaps, events, cfg, host)
        path = write_private(rdir / f"baseline-{host}.json", dumps(base))
        write_private(Path(str(path) + ".sha256"), f"{sha256_file(path)}  {path.name}\n")
        print(f"[behavior] wrote {path} (+ .sha256) from {len(snaps)} snapshot(s)")
        if len(snaps) < cfg["min_snapshots"]:
            print(f"[behavior] WARN: fewer than {cfg['min_snapshots']} snapshots; rarity findings will be suppressed")
        return 0

    if args.cmd == "score":
        if not args.snapshot and not args.events:
            print("[behavior] ERROR: give a snapshot and/or --events", file=sys.stderr)
            return 2
        base = load_baseline(args.baseline or rdir / f"baseline-{host}.json")
        findings, notes = [], []
        stem_parts, observed = [], ""
        if args.snapshot:
            snap = load_json(args.snapshot)
            if snap.get("host") != base["host"]:
                print("[behavior] ERROR: snapshot and baseline are for different hosts", file=sys.stderr)
                return 2
            f, n = score_snapshot(snap, base, cfg)
            findings += f
            notes += n
            stem_parts.append(Path(args.snapshot).stem)
            observed = snap["taken_at"]
        if args.events:
            events = load_events(args.events, pseudo)
            findings += score_events(events, cfg, base.get("known_periodic", []))
            stem_parts.append("events-" + hashlib.sha256("".join(sorted(sha256_file(p) for p in args.events)).encode()).hexdigest()[:12])
            if events and not observed:
                observed = datetime.fromtimestamp(max(e["ts"] for e in events), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rep = {"schema": SCHEMA, "kind": "report", "host": base["host"], "input": " + ".join(stem_parts),
               "observed_at": observed, "baseline_snapshots": base["snapshots"],
               "baseline_sha256": sha256_file(args.baseline or rdir / f"baseline-{host}.json"),
               "findings": findings, "notes": notes}
        return emit(rep, rdir, "-".join(stem_parts), args.wazuh_jsonl)

    if args.cmd == "beacon":
        events = load_events(args.events, pseudo)
        findings = score_events(events, cfg)
        stem = "beacon-" + hashlib.sha256("".join(sorted(sha256_file(p) for p in args.events)).encode()).hexdigest()[:12]
        observed = datetime.fromtimestamp(max(e["ts"] for e in events), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if events else ""
        rep = {"schema": SCHEMA, "kind": "report", "host": host, "input": stem, "observed_at": observed,
               "baseline_snapshots": 0, "findings": findings,
               "notes": ["connection events only; no baseline of known periodic traffic applied"]}
        return emit(rep, rdir, stem, args.wazuh_jsonl)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # operational failure: no partial report is published
        print(f"[behavior] ERROR: operational failure ({exc.__class__.__name__}: {redact(str(exc))})", file=sys.stderr)
        sys.exit(3)
