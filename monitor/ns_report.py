#!/usr/bin/env python3
"""Report on the NS probe history kept on the dns-log branch of IstiN/aiin-status.

  curl -fsSL https://raw.githubusercontent.com/IstiN/aiin-status/main/monitor/ns_report.py | python3
  python3 ns_report.py [--days 14] [--dir path/to/checked-out/dns-log]

Prints: probe runs, runs with any failed first attempt, per-NS/protocol failure
counts, persistent incidents with timestamps, and the failed attempts (UTC).
"""
import argparse
import csv
import glob
import io
import os
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

BASE = 'https://raw.githubusercontent.com/IstiN/aiin-status/dns-log/'


def load(name, d):
    if d:
        with open(os.path.join(d, name)) as f:
            return f.read()
    return urllib.request.urlopen(BASE + name, timeout=30).read().decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--days', type=int, default=14)
    ap.add_argument('--dir', default='')
    a = ap.parse_args()
    since = datetime.now(timezone.utc) - timedelta(days=a.days)
    months = sorted({(since + timedelta(days=i)).strftime('%Y-%m') for i in range(a.days + 1)} | {datetime.now(timezone.utc).strftime('%Y-%m')})
    runs = []
    for m in months:
        try:
            runs += list(csv.DictReader(io.StringIO(load('ns-runs-%s.csv' % m, a.dir))))
        except Exception:
            pass
    runs = [r for r in runs if r['ts_utc'] >= since.strftime('%Y-%m-%dT%H:%M:%SZ')]
    try:
        fails = list(csv.reader(io.StringIO(load('ns-failures.csv', a.dir))))
    except Exception:
        fails = []
    fails = [f for f in fails if f and f[0] >= since.strftime('%Y-%m-%dT%H:%M:%SZ')]
    print('NS probe report, last %d days (UTC). Runner: GitHub Actions ubuntu-latest, probes ns1/ns2.activeby.net over UDP+TCP, 3s timeout.' % a.days)
    if not runs:
        print('no runs recorded yet')
        return
    print('period: %s .. %s, %d probe runs (every ~10 min)' % (runs[0]['ts_utc'], runs[-1]['ts_utc'], len(runs)))
    first_bad = Counter()
    cols = [c for c in runs[0] if c.startswith('ns') and ('_udp_' in c or '_tcp_' in c)]
    for r in runs:
        for c in cols:
            if not r[c].startswith('ok:'):
                first_bad[c] += 1
    print('runs with a failed FIRST attempt: %d of %d' % (sum(1 for r in runs if any(not r[c].startswith('ok:') for c in cols)), len(runs)))
    for c in cols:
        print('  %-14s failed first attempt in %d runs' % (c, first_bad[c]))
    inc = [r for r in runs if r['incident'] == '1']
    print('persistent incidents (failed after 3 retries): %d runs' % len(inc))
    for r in inc:
        print('  %s run %s runner %s' % (r['ts_utc'], r['run_id'], r['runner_ip']))
    print('failed attempts (time | ns | ip | proto | query | attempt | result | rcode | ms | outcome):')
    for f in fails[-200:]:
        print('  ' + ' | '.join(f[:1] + f[2:]))
    ips = Counter(r['runner_ip'] for r in runs if r['incident'] == '1' or any(not r[c].startswith('ok:') for c in cols))
    if ips:
        print('runner public IPs of failing runs: %s' % dict(ips))


if __name__ == '__main__':
    main()
