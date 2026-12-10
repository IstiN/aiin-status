# dns-log

Data-only branch written by the Monitor workflow of IstiN/aiin-status (never merged into main).
Each monitor run (every 10 minutes, GitHub-hosted ubuntu-latest runner) queries aiin.by's
authoritative nameservers ns1.activeby.net (178.159.252.109) and ns2.activeby.net (178.159.240.120)
directly, over UDP and TCP, for `A obs.aiin.by` and `SOA aiin.by` (3 s timeout) and appends:

- `ns-runs-YYYY-MM.csv` - one line per run: UTC time, run id, runner public IP, incident flag, the
  FIRST-attempt result of each probe (`ok:<ms>` or timeout / SERVFAIL / REFUSED / ...), SOA serials,
  and the highest attempt number used.
- `ns-failures.csv` - one line per failed attempt (probe retried up to 3 times, ~25 s apart):
  UTC time, run id, NS, IP, protocol, query, attempt, result, rcode, ms, `recovered`|`persistent`.

Report for support:

    curl -fsSL https://raw.githubusercontent.com/IstiN/aiin-status/main/monitor/ns_report.py | python3 - --days 30

Raw files: https://github.com/IstiN/aiin-status/tree/dns-log
Per-incident evidence files (DoH answers, delegation, runner IP/region) are artifacts named
`dns-evidence-<UTC timestamp>` on the failing Monitor runs (kept 90 days).
