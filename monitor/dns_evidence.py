#!/usr/bin/env python3
"""Collect evidence for a DNS-related failure (for ActiveCloud support).

Runs after the probes, always. Does nothing unless this run saw a failing NS probe
attempt (even one a retry recovered) or monitor_probes.sh saw curl exit 6
("Could not resolve host"; hosts listed in $AIN_DNS_FLAG). Otherwise it writes
dns-evidence-<UTC timestamp>.txt into $AIN_NS_OUT and sets the step outputs
evidence=1 / evidence_file / evidence_name.

Only public information goes in: the runner's public IP and region, queries and
answers about public hostnames. No secrets are read.
"""
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ns_dns  # noqa: E402

OUT = os.environ.get('AIN_NS_OUT', '/tmp/ain-ns')
FLAG = os.environ.get('AIN_DNS_FLAG', '/tmp/ain_dns_flag')
NS = [('ns1', 'ns1.activeby.net', '178.159.252.109'), ('ns2', 'ns2.activeby.net', '178.159.240.120')]
NS3 = ('ns3', 'ns3.activeby.net', '178.159.250.29')  # serves aiin.by but is not delegated: control
BY_TLD = ['93.125.25.72', '31.44.5.245', '93.125.25.73']  # dns1/dns2/dns7... .tld.becloudby.*
GTLD = '192.5.6.30'  # a.gtld-servers.net (parent of activeby.net)
NAMES = [('obs.aiin.by', 'A'), ('aiin.by', 'NS'), ('aiin.by', 'SOA')]
DOH = [('Google', 'dns.google:443:8.8.8.8', 'https://dns.google/resolve?name=%s&type=%s'),
       ('Cloudflare', 'cloudflare-dns.com:443:1.1.1.1', 'https://cloudflare-dns.com/dns-query?name=%s&type=%s')]
lines = []


def out(s=''):
    lines.append(s)


def setout(**kv):
    go = os.environ.get('GITHUB_OUTPUT')
    if go:
        with open(go, 'a') as f:
            for k, v in kv.items():
                f.write('%s=%s\n' % (k, v))


def curl(args, timeout=12):
    try:
        return subprocess.run(['curl', '-sS', '-m', str(timeout)] + args, capture_output=True, text=True, timeout=timeout + 3).stdout
    except Exception as e:
        return 'curl failed: %r' % e


def fmt_rr(rrs):
    return '; '.join('%s %s ttl=%s %s' % (r['name'], r['type'], r['ttl'], r['data']) for r in rrs) or '(none)'


def main():
    state = {}
    try:
        state = json.load(open(os.path.join(OUT, 'ns_state.json')))
    except Exception:
        pass
    flagged = ''
    if os.path.exists(FLAG):
        flagged = sorted(set(open(FLAG).read().split()))
    if not state.get('any_fail') and not flagged:
        print('no DNS-related failure in this run: no evidence file')
        setout(evidence=0)
        return 0
    t = datetime.now(timezone.utc)
    name = 'dns-evidence-%s.txt' % t.strftime('%Y%m%dT%H%M%SZ')
    out('DNS evidence for aiin.by - generated %s' % t.strftime('%Y-%m-%dT%H:%M:%SZ'))
    repo = os.environ.get('GITHUB_REPOSITORY', 'IstiN/aiin-status')
    run = os.environ.get('GITHUB_RUN_ID', '')
    out('Run: %s/%s/actions/runs/%s (event %s)' % (os.environ.get('GITHUB_SERVER_URL', 'https://github.com'), repo, run, os.environ.get('GITHUB_EVENT_NAME', '?')))
    out('Runner: %s %s %s image %s' % (os.environ.get('RUNNER_NAME', '?'), os.environ.get('RUNNER_OS', '?'), os.environ.get('RUNNER_ARCH', '?'), os.environ.get('ImageVersion', '?')))
    ip = state.get('runner_ip', '')
    info = curl(['https://ipinfo.io/json'], 8)
    try:
        j = json.loads(info)
        out('Runner public IP: %s (%s, %s, %s; %s)' % (j.get('ip', ip), j.get('city'), j.get('region'), j.get('country'), j.get('org')))
    except Exception:
        out('Runner public IP: %s (ipinfo lookup failed)' % (ip or 'unknown'))
    out('')
    out('== Why this file exists')
    if state.get('any_fail'):
        out('- NS probe attempts failed (see below). Persistent incident: %s' % ('YES' if state.get('incident') else 'no (recovered on retry)'))
    if flagged:
        out('- curl exit 6 (Could not resolve host) for: %s' % ' '.join(flagged))
    out('')
    out('== NS probe attempts that failed in this run (UTC)')
    out('time | ns | ip | proto | query | attempt | result | rcode | ms')
    for a in state.get('attempts', []):
        if not a['ok']:
            out('%s | %s | %s | %s | %s %s | %s | %s | %s | %s' % (a['ts'], a['nsname'], a['ip'], a['proto'], a['qtype'], a['qname'], a['attempt'], a['label'], a['rcode'], a['ms']))
    if not any(not a['ok'] for a in state.get('attempts', [])):
        out('(none: only curl exit 6 triggered this file)')
    out('')
    out('== Fresh probe right now (same queries, UDP and TCP, 3s timeout)')
    for nsid, nsname, nip in NS + [NS3]:
        for qn, qt in [('obs.aiin.by', 'A'), ('aiin.by', 'SOA')]:
            for proto in ('udp', 'tcp'):
                r = ns_dns.query(nip, qn, qt, proto, 3)
                out('%s (%s) %s %s %s -> %s aa=%s %sms %s' % (nsname, nip, proto, qt, qn, r['result'], r['aa'], r['ms'], fmt_rr(r['answer'])[:200]))
    out('(ns3 serves aiin.by too but is not in the delegation; if ns1/ns2 fail while ns3 answers, the problem is specific to ns1/ns2.)')
    out('')
    out('== Public DoH answers right now (the Comment / extended_dns_errors text shows what the resolver saw)')
    for who, pin, url in DOH:
        for qn, qt in NAMES:
            body = curl(['--resolve', pin, '-H', 'accept: application/dns-json', url % (qn, qt)], 10).strip()
            try:
                j = json.loads(body)
                ans = '; '.join('%s ttl=%s %s' % (ns_dns.TYPE_NAMES.get(a.get('type'), a.get('type')), a.get('TTL'), a.get('data')) for a in j.get('Answer', [])) or '(no answer)'
                out('%s %s %s: Status=%s %s' % (who, qt, qn, j.get('Status'), ans))
                if j.get('Comment'):
                    out('   Comment: %s' % j['Comment'])
                if j.get('extended_dns_errors'):
                    out('   EDE: %s' % json.dumps(j['extended_dns_errors']))
            except Exception:
                out('%s %s %s: unparseable: %s' % (who, qt, qn, body[:300]))
    out('')
    out('== Delegation seen at the .by parent (non-recursive, UDP)')
    for tip in BY_TLD:
        r = ns_dns.query(tip, 'aiin.by', 'NS', 'udp', 4)
        out('%s -> %s answer=[%s] authority=[%s]' % (tip, r['result'], fmt_rr(r['answer']), fmt_rr(r['authority'])[:300]))
    r = ns_dns.query(GTLD, 'ns1.activeby.net', 'A', 'udp', 4)
    out('gTLD %s (parent of activeby.net) glue: authority=[%s] additional=[%s]' % (GTLD, fmt_rr(r['authority'])[:200], fmt_rr(r['additional'])[:300]))
    out('')
    if not shutil.which('dig'):
        subprocess.run('sudo -n apt-get install -y -qq dnsutils >/dev/null 2>&1', shell=True, timeout=90)
    if shutil.which('dig'):
        out('== dig +trace obs.aiin.by')
        try:
            out(subprocess.run(['dig', '+trace', '+time=3', '+tries=1', 'obs.aiin.by', 'A'], capture_output=True, text=True, timeout=60).stdout[-3500:])
        except Exception as e:
            out('dig +trace failed: %r' % e)
        for nsid, nsname, nip in NS:
            try:
                out('== dig @%s %s +norecurse +time=3 +tries=1 obs.aiin.by A' % (nsname, nip))
                out(subprocess.run(['dig', '@' + nip, '+norecurse', '+time=3', '+tries=1', 'obs.aiin.by', 'A'], capture_output=True, text=True, timeout=20).stdout[-1200:])
            except Exception as e:
                out('dig failed: %r' % e)
    else:
        out('== dig not available on this runner; the raw queries above are the evidence')
    os.makedirs(OUT, exist_ok=True)
    path = os.path.join(OUT, name)
    open(path, 'w').write('\n'.join(lines) + '\n')
    print('\n'.join(lines)[:6000])
    setout(evidence=1, evidence_file=path, evidence_name=name[:-4])
    return 0


if __name__ == '__main__':
    sys.exit(main())
