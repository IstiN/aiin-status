#!/usr/bin/env bash
set -uo pipefail

# AIIN production probes. Scheduled every 10 minutes by
# .github/workflows/monitor.yml (public repo IstiN/aiin-status: free Actions minutes); also runnable by hand:
#   AIN_TG_CHAT_ID=<id> AIN_TG_BOT_TOKEN=<token> bash monitor/monitor_probes.sh
#
# Every probe is a plain unauthenticated curl against the public surface —
# no AIIN secrets are needed or read here. Exit 1 on any mismatch, after a
# best-effort Telegram alert (the bot token arrives via env, never logged).
#
# Two guards keep the owner's phone quiet without hiding real outages:
#  1. RESOLVER FALLBACK — a runner's system resolver can fail for reasons
#     that have nothing to do with AIN (2026-12-04 08:37–09:20Z: GitHub's
#     runners could not resolve aiin.by for an hour while 1.1.1.1/8.8.8.8/
#     9.9.9.9 answered; ActiveCloud's ns1/ns2.activeby.net had been refusing
#     queries earlier that morning). When curl reports a resolver failure,
#     the host is looked up over DNS-over-HTTPS (pinned IP, no resolver
#     involved) and the request is retried with --resolve. A zone that is
#     really broken fails the DoH lookup too, so the probe still fails.
#  2. RETRY — a probe that fails is re-checked once after RETRY_DELAY
#     seconds; only a failure that survives the retry is reported (a
#     single-cycle blip must not page the owner).
# The state of the system resolver itself is reported as a diagnostic line
# (WARN, never fatal) so a runner-side DNS problem stays visible in the log.

TMP_ERR="$(mktemp)"
trap 'rm -f "$TMP_ERR"' EXIT
RETRY_DELAY="${AIN_MONITOR_RETRY_DELAY:-20}"
failures=()
HTTP_CODE="000"
# File-based counter: curl_probe runs inside $(...) (subshell), so an in-memory
# counter would never reach the summary line.
TMP_FALLBACK="$(mktemp)"
trap 'rm -f "$TMP_ERR" "$TMP_FALLBACK"' EXIT

# The product domain — ONE definition (AGENTS.md line 1): aiin.by, TWO letters
# "i". Every hostname below is built from it, and deploy/github/domain_guard.sh
# fails the commit if the one-i spelling ever shows up again (#204 → #212).
readonly DOMAIN='aiin.by'
readonly API="api.$DOMAIN" AUTH="auth.$DOMAIN" WWW="www.$DOMAIN" OBS="obs.$DOMAIN"

# name|expected|url — the plain HTTP probes. Order = report order.
PROBES=(
  "api /v1/models|200|https://$API/v1/models"
  "billing /health|200|https://$API/health"
  "platform /platform/health|200|https://$API/platform/health"
  "auth /login|200|https://$AUTH/login"
  "www /agent/product_config.json|200|https://$WWW/agent/product_config.json"
  "drive /files unauthenticated (401 expected)|401|https://$API/platform/v1/drive/files"
  "openobserve /healthz|200|https://$OBS/healthz"
)
CORS_NAME="CORS preflight /v1/chat/completions"
DRIVE_NAME="agent driveSync config live"
ALL_PROBES=("${PROBES[@]%%|*}" "$CORS_NAME" "$DRIVE_NAME")

# fallback_count — how many probes needed the DoH-pinned retry.
fallback_count() {
  grep -c . "$TMP_FALLBACK" 2>/dev/null || true
}

# aiin.by's authoritative servers (ns1/ns2.activeby.net, ActiveCloud). Used as
# a last-resort lookup path that needs no public recursive resolver at all.
# 2026-12-10 01:35Z: Google reported "Name servers did not respond
# 178.159.252.109, 178.159.240.120" and Cloudflare served a stale answer
# (EDE 0 Other Error) - the DoH fallback had nothing to return. Asking the
# authoritative servers directly from the runner can still work when a public
# resolver's network path to them is broken.
readonly AUTH_NS='178.159.252.109 178.159.240.120'

# auth_lookup HOST — first A record straight from the authoritative servers
# (UDP, then TCP). Prints the IP or nothing. Needs python3 (present on runners).
auth_lookup() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - "$1" $AUTH_NS <<'PY'
import socket, struct, sys, random
host, servers = sys.argv[1], sys.argv[2:]
def query(ip, tcp):
    q = struct.pack('>HHHHHH', random.randint(0, 65535), 0, 1, 0, 0, 0)
    q += b''.join(bytes([len(x)]) + x.encode() for x in host.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.settimeout(4)
    try:
        if tcp:
            s.connect((ip, 53)); s.sendall(struct.pack('>H', len(q)) + q)
            n = struct.unpack('>H', s.recv(2))[0]; d = b''
            while len(d) < n: d += s.recv(n - len(d))
        else:
            s.sendto(q, (ip, 53)); d = s.recv(4096)
    finally:
        s.close()
    return d
def skip_name(d, o):
    while True:
        if d[o] == 0: return o + 1
        if d[o] & 0xC0 == 0xC0: return o + 2
        o += 1 + d[o]
for tcp in (False, True):
    for ip in servers:
        try:
            d = query(ip, tcp)
            an = struct.unpack('>H', d[6:8])[0]
            o = skip_name(d, 12) + 4
            for _ in range(an):
                o = skip_name(d, o)
                t, _, _, rl = struct.unpack('>HHIH', d[o:o + 10]); o += 10
                if t == 1 and rl == 4:
                    print('.'.join(str(b) for b in d[o:o + 4])); sys.exit(0)
                o += rl
        except Exception:
            continue
sys.exit(1)
PY
}

# doh_lookup HOST — first A record from Google DNS (8.8.8.8) or Cloudflare
# (1.1.1.1) over HTTPS (resolver pinned, no system resolver involved), then
# straight from the authoritative servers. Prints the IP or nothing. A failed
# lookup is logged with its reason: before 2026-12-10 it was silent, so
# "resolver fallbacks used: 0" could not tell "never needed" from "needed, got
# nothing".
doh_lookup() {
  local host="$1" answer ip why=""
  for pin in "dns.google:443:8.8.8.8|https://dns.google/resolve?type=A&name=" \
             "cloudflare-dns.com:443:1.1.1.1|https://cloudflare-dns.com/dns-query?type=A&name="; do
    answer="$(curl -sS -m 8 --resolve "${pin%%|*}" -H 'accept: application/dns-json' \
      "${pin#*|}${host}" 2>/dev/null || true)"
    ip="$(sed -n 's/.*"type":1[^}]*"data":"\([0-9.]*\)".*/\1/p' <<<"$answer" | head -1)"
    if [[ -n "$ip" ]]; then
      printf '%s\n' "$ip"
      return 0
    fi
    why+=" ${pin%%:*}=Status:$(grep -o '"Status":[0-9]*' <<<"$answer" | head -1 | cut -d: -f2)"
  done
  if ip="$(auth_lookup "$host")" && [[ -n "$ip" ]]; then
    echo "WARN public DoH could not resolve $host (${why# }); authoritative servers answered $ip" >&2
    printf '%s\n' "$ip"
    return 0
  fi
  echo "WARN no resolver path could resolve $host (DoH${why}; authoritative ns1/ns2 silent) - real DNS outage" >&2
  return 1
}

# curl_probe URL [curl-args…] — prints the response body/headers and sets
# HTTP_CODE. On a resolver failure (curl 6) the host is pinned to a DoH
# answer and the request is retried once. curl's stderr ends up in TMP_ERR.
curl_probe() {
  local url="$1"
  shift
  local err host ip out
  err="$(mktemp)"
  out="$(curl -sS -m 20 -w '\n%{http_code}' "$@" "$url" 2>"$err" || true)"
  HTTP_CODE="${out##*$'\n'}"
  out="${out%$'\n'*}"
  if [[ "$HTTP_CODE" == "000" ]] && grep -q 'curl: (6)' "$err"; then
    host="$(sed -E 's#^https?://([^/]+).*#\1#' <<<"$url")"
    # Evidence for the DNS-evidence step (monitor/dns_evidence.py): remember that
    # curl exit 6 happened, and for which host.
    echo "$host" >> "${AIN_DNS_FLAG:-/tmp/ain_dns_flag}"
    if ip="$(doh_lookup "$host")"; then
      echo "WARN system resolver failed for $host — retrying with --resolve $host:443:$ip (DoH)" >&2
      echo "$host" >> "$TMP_FALLBACK"
      : > "$err"
      out="$(curl -sS -m 20 -w '\n%{http_code}' --resolve "$host:443:$ip" "$@" "$url" 2>"$err" || true)"
      HTTP_CODE="${out##*$'\n'}"
      out="${out%$'\n'*}"
    fi
  fi
  cat "$err" > "$TMP_ERR"
  rm -f "$err"
  printf '%s' "$out"
}

# Both checkers print one result line and return 1 on a mismatch; they never
# touch `failures` themselves — the caller (run_pass) records it, because a
# checker invoked through $(...) runs in a subshell and an array append there
# would be lost.
check() {
  local name="$1" expected="$2" url="$3"
  curl_probe "$url" -o /dev/null >/dev/null
  if [[ "$HTTP_CODE" == "$expected" ]]; then
    echo "ok   $name (HTTP $HTTP_CODE)"
    return 0
  fi
  echo "FAIL $name — got ${HTTP_CODE:-none}, want $expected ${TMP_ERR:+[$(tr '\n' ' ' < "$TMP_ERR")]}"
  return 1
}

# All five preflight headers must be echoed back (billing CORS middleware,
# services/billing/cmd/server/main.go AllowHeaders).
check_cors() {
  local url="https://$API/v1/chat/completions"
  local want="authorization content-type x-aiin-thread x-aiin-free-ticket x-demo-anon if-match"
  local headers status
  status="$(curl_probe "$url" -o /dev/null -D - -X OPTIONS \
    -H "Origin: https://$WWW" \
    -H 'Access-Control-Request-Method: POST' \
    -H "Access-Control-Request-Headers: $want" | tr -d '\r' | tr 'A-Z' 'a-z' || true)"
  local code
  code="$(sed -n 's#^http/[0-9.]* \([0-9]\{3\}\).*#\1#p' <<<"$status" | head -1)" # curl_probe runs in a subshell here: HTTP_CODE would be lost
  headers="$(sed -n 's#^access-control-allow-headers:[[:space:]]*##p' <<<"$status" | head -1)"
  local missing=()
  local h
  for h in $want; do
    [[ ",${headers// /,}," == *",$h,"* ]] || missing+=("$h")
  done
  if [[ "$code" == 20* && ${#missing[@]} -eq 0 ]]; then
    echo "ok   $CORS_NAME (HTTP $code, all headers echoed)"
    return 0
  fi
  echo "FAIL $CORS_NAME — code=${code:-none} missing=[${missing[*]:-}] headers='$headers'"
  return 1
}

# drive config content — the /agent/ probe above only checks HTTP 200; a
# config regression (e.g. the driveSync block dropped from the emitted
# profile) returns 200 with a silently disabled feature. Require both the
# feature flag and the driveSync block in the emitted profile.
check_drive_config() {
  local url="https://$WWW/agent/product_config.json"
  local body_file
  body_file="$(mktemp)"
  curl_probe "$url" -o "$body_file" >/dev/null
  local has_block=0 has_flag=0
  # Parse the JSON properly: the pinned generator switched from compact to
  # pretty-printed emission at pin 95e4370, so a grep for '"driveSync":{'
  # false-failed on a perfectly good config (monitor red 2026-12-06).
  if python3 - "$body_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
flags = d.get('featureFlags') or []
block = d.get('driveSync') or {}
ok = ('drive' in flags and 'driveSync' in flags
      and isinstance(block, dict) and bool(block.get('endpoint')))
sys.exit(0 if ok else 1)
PY
  then
    has_block=1 has_flag=1
  fi
  local size
  size="$(wc -c <"$body_file" | tr -d ' ')"
  rm -f "$body_file"
  if [[ "$HTTP_CODE" == 200 && "$has_block" == 1 && "$has_flag" == 1 ]]; then
    echo "ok   $DRIVE_NAME (HTTP 200, flags + driveSync block present, ${size}B)"
    return 0
  fi
  echo "FAIL $DRIVE_NAME — code=${HTTP_CODE:-none} block=$has_block flag=$has_flag size=${size:-0}"
  return 1
}

# dns_report — diagnostic only: can THIS runner's system resolver see the
# zone? Printed as a WARN when not, never fails the run (the HTTP probes
# cover a real outage through the DoH fallback).
dns_report() {
  local name="$API" answer
  if command -v dig >/dev/null 2>&1; then
    answer="$(dig +short +time=5 +tries=1 "$name" A 2>/dev/null | head -1)"
  elif command -v python3 >/dev/null 2>&1; then
    answer="$(python3 -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' "$name" 2>/dev/null | head -1)"
  else
    echo "info system resolver check skipped (no dig/python3)"
    return 0
  fi
  if [[ -n "$answer" ]]; then
    echo "ok   system resolver: $name -> $answer"
  else
    echo "WARN system resolver cannot resolve $name (DNS view of this runner only — HTTP probes above used the DoH fallback if needed)"
  fi
  # What the public resolvers say right now — tells a runner-side resolver
  # problem apart from the zone being refused for everyone.
  local pin body code
  for pin in "dns.google:443:8.8.8.8|https://dns.google/resolve?type=A&name=$name" \
             "cloudflare-dns.com:443:1.1.1.1|https://cloudflare-dns.com/dns-query?type=A&name=$name"; do
    body="$(curl -sS -m 8 --resolve "${pin%%|*}" -H 'accept: application/dns-json' -w '\n%{http_code}' "${pin#*|}" 2>&1 || true)"
    code="${body##*$'\n'}"
    body="${body%$'\n'*}"
    printf 'info DoH %s: HTTP %s Status=%s %s\n' "${pin%%:*}" "$code" \
      "$(grep -o '"Status":[0-9]*' <<<"$body" | head -1 | cut -d: -f2)" \
      "$(grep -o '"Comment":\(\[[^]]*\]\|"[^"]*"\)' <<<"$body" | head -1 | cut -c12- | tr -d '"[]' | cut -c1-160)"
  done
}

# run_probe NAME — runs the one probe called NAME; its exit status is the
# probe's verdict.
run_probe() {
  local name="$1" spec n e u
  if [[ "$name" == "$CORS_NAME" ]]; then
    check_cors
    return
  fi
  if [[ "$name" == "$DRIVE_NAME" ]]; then
    check_drive_config
    return
  fi
  for spec in "${PROBES[@]}"; do
    if [[ "${spec%%|*}" == "$name" ]]; then
      IFS='|' read -r n e u <<<"$spec"
      check "$n" "$e" "$u"
      return
    fi
  done
  echo "FAIL $name — unknown probe (not in PROBES)"
  return 1
}

# run_pass NAME... — runs the named probes in THIS shell, prints each result
# line and appends the failures to `failures`. PASS_LABEL, when set, replaces
# the "ok" prefix (used by the retry pass: "retry ok").
run_pass() {
  local probe out
  for probe in "$@"; do
    if out="$(run_probe "$probe")"; then
      [[ -n "${PASS_LABEL:-}" ]] && out="${PASS_LABEL}${out#ok   }"
    else
      failures+=("$probe")
      [[ "$out" == *"Could not resolve host"* ]] && dns_class=1
    fi
    printf '%s\n' "$out"
  done
}

dns_class=0
dns_report
run_pass "${ALL_PROBES[@]}"

if [[ ${#failures[@]} -gt 0 ]]; then
  first_failures=("${failures[@]}")
  # A failure whose curl error was a resolver failure ("Could not resolve host")
  # is a DNS outage, not an HTTP one. Public DNS blips last minutes, so those
  # get up to AIN_MONITOR_DNS_RETRIES re-checks AIN_MONITOR_DNS_RETRY_DELAY
  # apart (default 3 x 60s) before anything is sent; plain HTTP failures keep
  # the single short retry.
  attempts=1
  delay="$RETRY_DELAY"
  if (( dns_class )); then
    attempts="${AIN_MONITOR_DNS_RETRIES:-3}"
    delay="${AIN_MONITOR_DNS_RETRY_DELAY:-60}"
  fi
  for (( attempt = 1; attempt <= attempts && ${#failures[@]} > 0; attempt++ )); do
    echo "--- ${#failures[@]} probe(s) failed; re-checking after ${delay}s (attempt $attempt/$attempts, dns_class=$dns_class) ---"
    sleep "$delay"
    retry_set=("${failures[@]}")
    failures=()
    PASS_LABEL="retry ok   "
    run_pass "${retry_set[@]}"
    unset PASS_LABEL
  done
  for probe in "${first_failures[@]}"; do
    if [[ " ${failures[*]-} " != *" $probe "* ]]; then
      echo "RECOVERED $probe — passed on retry, not alerted"
    fi
  done
fi

# NS probes (monitor/ns_probe.py, run by the workflow just before this script)
# leave their verdict in AIN_NS_ALERT_FILE: non-empty = an authoritative
# nameserver kept failing across its retries (a real incident).
ns_alert=""
if [[ -n "${AIN_NS_ALERT_FILE:-}" && -s "$AIN_NS_ALERT_FILE" ]]; then
  ns_alert="$(cat "$AIN_NS_ALERT_FILE")"
fi

if [[ ${#failures[@]} -eq 0 && -z "$ns_alert" ]]; then
  echo "All probes passed. (resolver fallbacks used: $(fallback_count))"
  exit 0
fi

if [[ ${#failures[@]} -gt 0 ]]; then
  echo "${#failures[@]} probe(s) failed: ${failures[*]} (resolver fallbacks used: $(fallback_count))"
fi
[[ -n "$ns_alert" ]] && echo "NS incident: $ns_alert"

if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-IstiN/aiin-status}/actions/runs/$GITHUB_RUN_ID"
else
  run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-IstiN/aiin-status}/actions/workflows/monitor.yml"
fi
msg=""
if [[ -n "$ns_alert" ]]; then
  if [[ ${#failures[@]} -eq 0 ]]; then
    msg+="⚠️ DNS warning (HTTP-проверки пока проходят, вероятно из кешей):"$'\n'
  else
    msg+="🔴 DNS:"$'\n'
  fi
  msg+="$ns_alert"$'\n'
fi
if [[ ${#failures[@]} -gt 0 ]]; then
  msg+="🔴 AIIN monitor: ${#failures[@]} probe(s) failed (persisted after retries):"$'\n'"${failures[*]}"$'\n'
fi
msg+="run: $run_url (доказательства: артефакт dns-evidence-* или tcp-evidence-*)"

# Telegram alert (best-effort: alerting problems must not mask probe results).
chat_id="${AIN_TG_CHAT_ID:-}"
token="${AIN_TG_BOT_TOKEN:-}"
if [[ "${AIN_ALERT_SUPPRESS:-0}" == "1" ]]; then
  echo "Alert suppressed (AIN_ALERT_SUPPRESS=1). Message would have been:"
  printf '%s\n' "$msg"
elif [[ -z "$token" ]]; then
  echo "WARN: no bot token (AIN_TG_BOT_TOKEN env) — alert not sent"
elif [[ ! "$chat_id" =~ ^-?[0-9]+$ ]]; then
  echo "WARN: AIN_TG_CHAT_ID is unset or still the placeholder — owner must set the repo variable; alert not sent"
else
  if curl -fsS -m 15 -X POST "https://api.telegram.org/bot${token}/sendMessage" \
      --data-urlencode "chat_id=${chat_id}" \
      --data-urlencode "text=${msg}" > /dev/null; then
    echo "Telegram alert sent (chat id masked)"
  else
    echo "WARN: Telegram sendMessage failed — check bot token / chat id"
  fi
fi

exit 1
