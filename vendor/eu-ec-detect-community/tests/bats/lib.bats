#!/usr/bin/env bats
# Unit tests for the safety primitives in scripts/lib.sh.
# These lock in CIDR math, env-loading-as-data, and name sanitization.
# Address ranges used here are documentation or generic private prefixes,
# not a deployment's authorized scope.

setup() {
  REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
  # shellcheck source=/dev/null
  source "$REPO_ROOT/scripts/lib.sh"
}

# --- CIDR math (network isolation preflight) ---

@test "cidr_overlap: supernet overlaps subnet" {
  run cidr_overlap 10.0.0.0/8 10.1.2.0/24
  [ "$status" -eq 0 ]
}

@test "cidr_overlap: disjoint ranges do not overlap" {
  run cidr_overlap 10.0.0.0/8 192.168.0.0/16
  [ "$status" -eq 1 ]
}

@test "cidr_overlap: IPv4 and IPv6 never overlap" {
  run cidr_overlap 10.0.0.0/8 fd00::/8
  [ "$status" -eq 1 ]
}

@test "cidr_overlap: default route 0.0.0.0/0 overlaps a documentation prefix" {
  run cidr_overlap 0.0.0.0/0 192.0.2.0/24
  [ "$status" -eq 0 ]
}

@test "cidr_overlap: invalid input returns 2" {
  run cidr_overlap not-a-cidr 10.0.0.0/8
  [ "$status" -eq 2 ]
}

@test "cidr_contains: a /16 contains an in-range address" {
  run cidr_contains 10.0.0.0/16 10.0.5.1
  [ "$status" -eq 0 ]
}

@test "cidr_contains: a /16 excludes an out-of-range address" {
  run cidr_contains 10.0.0.0/16 10.1.0.1
  [ "$status" -eq 1 ]
}

@test "cidr_list_overlaps: detects overlap with any list member" {
  run cidr_list_overlaps "10.0.0.0/8,192.0.2.0/24" 192.0.2.0/28
  [ "$status" -eq 0 ]
}

@test "cidr_list_overlaps: no overlap when disjoint from all members" {
  run cidr_list_overlaps "10.0.0.0/8,192.168.0.0/16" 192.0.2.0/24
  [ "$status" -eq 1 ]
}

# --- Environment loading as data, never as code ---

@test "load_env: sets a well-formed EU_ value" {
  tmp="$(mktemp)"; chmod 600 "$tmp"
  printf 'EU_SAFE=hello-world_1.2\n' > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'; printf 'val=%s' \"\${EU_SAFE:-UNSET}\""
  rm -f "$tmp"
  [ "$status" -eq 0 ]
  [[ "$output" == *"val=hello-world_1.2"* ]]
}

@test "load_env: a value with shell metacharacters is rejected, not executed" {
  tmp="$(mktemp)"; chmod 600 "$tmp"
  canary="$(mktemp)"; rm -f "$canary"
  printf 'EU_EVIL=$(touch %s)\n' "$canary" > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'; printf 'val=%s' \"\${EU_EVIL:-UNSET}\""
  rm -f "$tmp"
  [ ! -e "$canary" ]          # command substitution must never have run
  [[ "$output" == *"val=UNSET"* ]]  # the metachar line must be ignored
}

@test "load_env: refuses a world-readable env file" {
  tmp="$(mktemp)"; chmod 644 "$tmp"
  printf 'EU_SAFE=x\n' > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'"
  rm -f "$tmp"
  [ "$status" -ne 0 ]
}

# --- Name/host sanitization (report-path safety) ---

@test "sanitize_name: strips path traversal" {
  run sanitize_name "../../etc/passwd"
  [ "$status" -eq 0 ]
  [[ "$output" != *".."* ]]
  [[ "$output" != *"/"* ]]
}

# --- Strict .env parser: injection and malformed-content regressions ---

_eu_load() { # _eu_load CONTENT: write CONTENT to a 600 temp file and load it
  local tmp; tmp="$(mktemp)"; chmod 600 "$tmp"
  printf '%b' "$1" > "$tmp"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$tmp'; rc=\$?; printf 'rc=%s val=%s' \"\$rc\" \"\${EU_X:-UNSET}\""
  rm -f "$tmp"
}

@test "load_env: \$() command substitution is rejected and never run" {
  canary="$(mktemp -u)"
  _eu_load "EU_X=\$(touch $canary)\n"
  [ ! -e "$canary" ]
  [[ "$output" == *"rc=1 val=UNSET"* ]]
  [[ "$output" == *"line 1 rejected"* ]]
}

@test "load_env: backticks are rejected and never run" {
  canary="$(mktemp -u)"
  _eu_load "EU_X=\`touch $canary\`\n"
  [ ! -e "$canary" ]
  [[ "$output" == *"rc=1 val=UNSET"* ]]
}

@test "load_env: \${} expansion is rejected, quoted or not" {
  _eu_load 'EU_X=${HOME}\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
  _eu_load 'EU_X="${HOME}"\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
}

@test "load_env: ; | & < > are rejected" {
  for v in 'a;id' 'a|id' 'a&id' 'a<b' 'a>b' '"a;id"'; do
    _eu_load "EU_X=$v\n"
    [[ "$output" == *"rc=1 val=UNSET"* ]] || { echo "accepted: $v"; return 1; }
  done
}

@test "load_env: control characters and NUL bytes are rejected" {
  _eu_load 'EU_X=a\001b\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
  _eu_load 'EU_X=ab\000\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
}

@test "load_env: one bad line fails the whole file closed" {
  _eu_load 'EU_X=good\nEU_Y=$(id)\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
  [[ "$output" == *"line 2 rejected"* ]]
  [[ "$output" != *"(id)"* ]]   # the rejected value is never echoed
}

@test "load_env: malformed keys and spacing are rejected" {
  for l in 'eu_x=1' '1EU=1' 'EU_X = 1' 'export EU_X=1' 'EU-X=1' 'EU_X' 'EU_X="unterminated' 'EU_X="a"b' 'EU_X=a b'; do
    _eu_load "$l\n"
    [[ "$output" == *"rc=1 val=UNSET"* ]] || { echo "accepted: $l"; return 1; }
  done
}

@test "load_env: quotes, comments and CRLF are handled consistently" {
  _eu_load '# full-line comment\n   # indented comment\n\nEU_X="quoted.value" # trailing\n'
  [[ "$output" == *"rc=0 val=quoted.value"* ]]
  _eu_load "EU_X='single'\n"
  [[ "$output" == *"rc=0 val=single"* ]]
  _eu_load 'EU_X=plain # trailing comment\n'
  [[ "$output" == *"rc=0 val=plain"* ]]
  _eu_load 'EU_X=crlf\r\n'
  [[ "$output" == *"rc=0 val=crlf"* ]]
  _eu_load 'EU_X=last-line-no-newline'
  [[ "$output" == *"rc=0 val=last-line-no-newline"* ]]
}

@test "load_env: '#' without preceding space is not a comment (and is rejected by the value charset)" {
  _eu_load 'EU_X=a#b\n'
  [[ "$output" == *"rc=1 val=UNSET"* ]]
}

@test "load_env: refuses a group-writable .env.example" {
  d="$(mktemp -d)"
  printf 'EU_X=1\n' > "$d/.env.example"
  chmod 664 "$d/.env.example"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$d/.env.example'"
  [ "$status" -ne 0 ]
  chmod 644 "$d/.env.example"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$d/.env.example' && printf 'val=%s' \"\$EU_X\""
  rm -rf "$d"
  [ "$status" -eq 0 ]
  [[ "$output" == *"val=1"* ]]
}

@test "load_env: refuses a symlinked .env" {
  d="$(mktemp -d)"; printf 'EU_X=1\n' > "$d/real"; chmod 600 "$d/real"; ln -s "$d/real" "$d/.env"
  run bash -c "source '$REPO_ROOT/scripts/lib.sh'; load_env '$d/.env'"
  rm -rf "$d"
  [ "$status" -ne 0 ]
}

# --- Path validation ---

@test "eu_safe_path: rejects empty, .., and control characters" {
  run eu_safe_path ""
  [ "$status" -ne 0 ]
  run eu_safe_path "a/../b"
  [ "$status" -ne 0 ]
  run eu_safe_path ".."
  [ "$status" -ne 0 ]
  run eu_safe_path $'a\nb'
  [ "$status" -ne 0 ]
  run eu_safe_path $'a\tb'
  [ "$status" -ne 0 ]
}

@test "eu_safe_path: enforces the expected root" {
  run eu_safe_path reports/x.txt /srv/repo
  [ "$status" -eq 0 ]
  [ "$output" = /srv/repo/reports/x.txt ]
  run eu_safe_path /etc/passwd /srv/repo
  [ "$status" -ne 0 ]
  run eu_safe_path /srv/repository/x /srv/repo
  [ "$status" -ne 0 ]
  run eu_safe_path a..b/c
  [ "$status" -eq 0 ]
}
