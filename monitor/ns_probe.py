#!/usr/bin/env python3
"""Direct probes of aiin.by's authoritative nameservers (ActiveCloud).

Every run asks BOTH nameservers, over UDP and TCP, for 'A obs.aiin.by' and
'SOA aiin.by' with a short timeout, and records timestamp / NS / protocol /
result / latency / SOA serial. A failing probe (timeout, rcode != NOERROR,
non-authoritative, empty answer) is retried up to AIN_NS_RETRIES times
AIN_NS_RETRY_DELAY seconds apart; only a failure that survives every retry is an
incident. All attempts are kept so a support ticket can show blips too.

Outputs (in $AIN_NS_OUT, default /tmp/ain-ns):
  ns_state.json        everything, for dns_evidence.py
  ns_alert.txt         Telegram lines (Russian); empty when there is no incident
  ns_run_row.csv       one CSV line for this run (history)
  ns_failure_rows.csv  one CSV line per failed attempt (history)
and a table in $GITHUB_STEP_SUMMARY. Always exits 0: judging is monitor_probes.sh's job.

Env: AIN_NS_OVERRIDE=ns1|ns2|both  point that NS at 192.0.2.1 (TEST-NET, never
answers) to test the failure path.
"""
import csv
import io
import json
import os
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ns_dns  # noqa: E402

DOMAIN = 'aiin.by'
NAMESERVERS = [('ns1', 'ns1.activeby.net', '178.159.252.109'),
               ('ns2', 'ns2.activeby.net', '178.159.240.120')]
QUERIES = [('obs.aiin.by', 'A'), ('aiin.by', 'SOA')]
PROTOS = ['udp', 'tcp']
TIMEOUT = float(os.environ.get('AIN_NS_TIMEOUT', '3'))
RETRIES = int(os.environ.get('AIN_NS_RETRIES', '3'))
RETRY_DELAY = float(os.environ.get('AIN_NS_RETRY_DELAY', '25'))
OVERRIDE = os.environ.get('AIN_NS_OVERRIDE', '').strip().lower()
OUT = os.environ.get('AIN_NS_OUT', '/tmp/ain-ns')
HEADER = ('ts_utc,run_id,event,runner_ip,incident,'
          + ','.join('%s_%s_%s' % (n, p, 'A' if q == 'A' else 'SOA') for n, _, _ in NAMESERVERS for p in PROTOS for _, q in QUERIES)
          + ',ns1_serial,ns2_serial,max_attempts')


def now():
    return datetime.now(timezone.utc)


def stamp(t=None):
    return (t or now()).strftime('%Y-%m-%dT%H:%M:%SZ')


def judge(res, qtype):
    """(ok, label) for one answer."""
    if res['result'] != 'NOERROR':
        return False, res['result']
    if not res['aa']:
        return False, 'NOT-AUTHORITATIVE'
    if not any(rr['type'] == qtype for rr in res['answer']):
        return False, 'EMPTY-ANSWER'
    return True, 'ok'


def run_one(probe):
    nsid, nsname, ip, proto, qname, qtype = probe
    t = now()
    res = ns_dns.query(ip, qname, qtype, proto, TIMEOUT)
    ok, label = judge(res, qtype)
    return {'ts': stamp(t), 'ns': nsid, 'nsname': nsname, 'ip': ip, 'proto': proto, 'qname': qname,
            'qtype': qtype, 'ok': ok, 'label': label, 'rcode': res['rcode'], 'ms': res['ms'],
            'serial': res['serial'],
            'answer': [rr['data'] for rr in res['answer'] if rr['type'] == qtype]}


def run_round(probes):
    with ThreadPoolExecutor(max_workers=len(probes) or 1) as pool:
        return list(pool.map(run_one, probes))


def main():
    os.makedirs(OUT, exist_ok=True)
    servers = []
    for nsid, nsname, ip in NAMESERVERS:
        if OVERRIDE == 'both' or OVERRIDE == nsid:
            ip = '192.0.2.1'
        servers.append((nsid, nsname, ip))
    probes = [(n, nm, ip, p, q, t) for n, nm, ip in servers for p in PROTOS for q, t in QUERIES]
    attempts = []  # every attempt, in order, with its attempt number
    final = {}     # probe key -> last attempt
    first = {}     # probe key -> first attempt
    rounds = {}
    pending = probes
    for attempt in range(1, RETRIES + 2):
        if attempt > 1:
            time.sleep(RETRY_DELAY)
        results = run_round(pending)
        nxt = []
        for probe, r in zip(pending, results):
            key = probe[0] + '|' + probe[3] + '|' + probe[5]
            r['attempt'] = attempt
            attempts.append(r)
            first.setdefault(key, r)
            final[key] = r
            rounds[key] = attempt
            if not r['ok']:
                nxt.append(probe)
        pending = nxt
        if not pending:
            break

    persistent = [k for k, r in final.items() if not r['ok']]
    recovered = [k for k, r in final.items() if r['ok'] and rounds[k] > 1]
    max_attempts = max(rounds.values())
    serials = {}
    for k, r in final.items():
        if r['serial'] is not None:
            serials.setdefault(r['ns'], r['serial'])

    # incident: failing NS -> {proto: set(labels)} and the first failure time
    bad = {}
    first_fail = None
    for a in attempts:
        if not a['ok'] and first_fail is None:
            first_fail = a['ts']
    for k in persistent:
        r = final[k]
        bad.setdefault(r['ns'], {}).setdefault(r['proto'], set()).add(r['label'])

    def describe(protos):
        labels = set().union(*protos.values())
        names = {'udp': 'UDP', 'tcp': 'TCP'}
        pr = '+'.join(names[p] for p in PROTOS if p in protos)
        if len(labels) == 1:
            return '%s %s' % (next(iter(labels)), pr)
        return ', '.join('%s %s' % (names[p], '/'.join(sorted(protos[p]))) for p in PROTOS if p in protos)

    alert = ''
    if bad:
        hhmm = (first_fail or stamp())[11:16]
        descs = {n: describe(p) for n, p in bad.items()}
        if len(set(descs.values())) == 1:
            ids = '/'.join(n for n, _, _ in servers if n in bad)
            verb = 'не отвечают' if len(bad) > 1 else 'не отвечает'
            alert = 'NS %s %s: %s с %s UTC (после %d повторов)' % (ids, verb, next(iter(descs.values())), hhmm, RETRIES)
        else:
            alert = '\n'.join('NS %s не отвечает: %s с %s UTC (после %d повторов)' % (n, d, hhmm, RETRIES) for n, d in descs.items())
    open(os.path.join(OUT, 'ns_alert.txt'), 'w').write(alert)

    runner_ip = ''
    try:
        runner_ip = urllib.request.urlopen('https://api.ipify.org', timeout=5).read().decode().strip()
    except Exception:
        pass
    run_id = os.environ.get('GITHUB_RUN_ID', 'local')
    event = os.environ.get('GITHUB_EVENT_NAME', 'local')
    ts = stamp()

    cells = []
    for nsid, _, _ in servers:
        for p in PROTOS:
            for _, qt in QUERIES:
                f = first.get('%s|%s|%s' % (nsid, p, qt))
                cells.append(('ok:%d' % round(f['ms'])) if f['ok'] else f['label'])
    row = io.StringIO()
    csv.writer(row, lineterminator='\n').writerow(
        [ts, run_id, event, runner_ip, 1 if bad else 0] + cells
        + [serials.get('ns1', ''), serials.get('ns2', ''), max_attempts])
    open(os.path.join(OUT, 'ns_run_row.csv'), 'w').write(row.getvalue())
    open(os.path.join(OUT, 'ns_header.csv'), 'w').write(HEADER + '\n')
    frows = io.StringIO()
    w = csv.writer(frows, lineterminator='\n')
    for a in attempts:
        if not a['ok']:
            key = a['ns'] + '|' + a['proto'] + '|' + a['qtype']
            w.writerow([a['ts'], run_id, a['ns'], a['ip'], a['proto'], a['qname'], a['qtype'], a['attempt'],
                        a['label'], '' if a['rcode'] is None else a['rcode'], a['ms'], 'persistent' if key in persistent else 'recovered'])
    open(os.path.join(OUT, 'ns_failure_rows.csv'), 'w').write(frows.getvalue())
    json.dump({'ts': ts, 'run_id': run_id, 'runner_ip': runner_ip, 'override': OVERRIDE, 'incident': bool(bad),
               'persistent': persistent, 'recovered': recovered, 'attempts': attempts, 'alert': alert,
               'serials': serials, 'first_fail': first_fail, 'any_fail': any(not a['ok'] for a in attempts)},
              open(os.path.join(OUT, 'ns_state.json'), 'w'), indent=1)

    # step summary
    lines = ['## Authoritative NS probes (%s)' % ts, '']
    if OVERRIDE and OVERRIDE != 'none':
        lines += ['> **SIMULATION**: %s pointed at 192.0.2.1 (TEST-NET, never answers). Alerts suppressed, history not written.' % OVERRIDE, '']
    status = 'INCIDENT - ' + alert.replace('\n', '; ') if bad else ('ok' + (' (%d probe(s) needed a retry: blip)' % len(recovered) if recovered else ''))
    lines += ['**Status:** ' + status, '', 'Runner public IP: ' + (runner_ip or 'unknown'), '',
              '| NS | IP | Proto | Query | Result | ms | Attempts | SOA serial |', '|---|---|---|---|---|---|---|---|']
    for nsid, nsname, ip in servers:
        for p in PROTOS:
            for qn, qt in QUERIES:
                k = '%s|%s|%s' % (nsid, p, qt)
                r = final[k]
                res = ('OK' if r['ok'] else '**FAIL ' + r['label'] + '**')
                lines.append('| %s | %s | %s | %s %s | %s | %s | %d | %s |' % (
                    nsname, ip, p.upper(), qt, qn, res, '' if r['ms'] is None else round(r['ms']), rounds[k],
                    r['serial'] if r['serial'] is not None else ''))
    a_sets = {r['ns']: tuple(sorted(r['answer'])) for k, r in final.items() if r['qtype'] == 'A' and r['ok']}
    if len(set(a_sets.values())) > 1 or len(set(serials.values())) > 1:
        lines += ['', 'WARN: ns1 and ns2 disagree (A answers %s, serials %s)' % (a_sets, serials)]
    lines += ['']
    text = '\n'.join(lines)
    print(text)
    summ = os.environ.get('GITHUB_STEP_SUMMARY')
    if summ:
        open(summ, 'a').write(text + '\n')
    go = os.environ.get('GITHUB_OUTPUT')
    if go:
        open(go, 'a').write('incident=%d\nany_fail=%d\n' % (1 if bad else 0, 1 if any(not a['ok'] for a in attempts) else 0))
    return 0


if __name__ == '__main__':
    sys.exit(main())
