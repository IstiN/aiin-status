#!/usr/bin/env python3
"""Collect evidence when the HTTP probes fail but DNS was fine (TCP :443 refused).

Why: runs 48819265448 (2026-12-11 15:56Z) and 48924242879 (2026-12-12 03:17Z)
failed ALL probes on every vhost of 185.47.152.56 with
"curl: (7) Failed to connect ... port 443" while Caddy, the host and ufw were
healthy. This script records, right after such a failure, whether the refusal
is global or specific to this runner's network path:
  - plain TCP connects to the prod IP (:443, :80) and to controls (ns1:53,
    1.1.1.1:443) from this runner, with errno and timing;
  - the same TCP check from several independent nodes via check-host.net;
  - the runner's public IP and a short traceroute/tracepath (best effort).

Runs only when the HTTP step failed (workflow condition) or when forced with
AIN_TCP_FORCE=1 (manual dispatch input). Writes tcp-evidence-<UTC>.txt into
$AIN_NS_OUT and sets the step outputs evidence=1 / evidence_file / evidence_name.
Only public information; no secrets are read.
"""
import errno
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

OUT = os.environ.get('AIN_NS_OUT', '/tmp/ain-ns')
PROD_IP = os.environ.get('AIN_PROD_IP', '185.47.152.56')
HOSTS = ['api.aiin.by', 'www.aiin.by', 'auth.aiin.by', 'obs.aiin.by']
lines = []


def out(s=''):
    lines.append(s)
    print(s)


def setout(**kv):
    go = os.environ.get('GITHUB_OUTPUT')
    if go:
        with open(go, 'a') as f:
            for k, v in kv.items():
                f.write('%s=%s\n' % (k, v))


def tcp(ip, port, timeout=5):
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return 'OPEN', int((time.time() - t0) * 1000)
    except socket.timeout:
        return 'TIMEOUT', int((time.time() - t0) * 1000)
    except OSError as e:
        return '%s(%s)' % (errno.errorcode.get(e.errno, e.errno), e.strerror), int((time.time() - t0) * 1000)


def http_json(url, timeout=15):
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'aiin-status-monitor'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def run(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout + p.stderr).strip()
    except Exception as e:
        return 'failed: %r' % e


def main():
    os.makedirs(OUT, exist_ok=True)
    now = datetime.now(timezone.utc)
    out('# TCP evidence for %s:443 (UTC %s)' % (PROD_IP, now.strftime('%Y-%m-%dT%H:%M:%SZ')))
    try:
        out('Runner public IP: %s' % urllib.request.urlopen('https://api.ipify.org', timeout=10).read().decode())
    except Exception as e:
        out('Runner public IP: unknown (%r)' % e)
    out('')
    out('## Resolution (system resolver)')
    for h in HOSTS:
        try:
            out('%s -> %s' % (h, ', '.join(sorted({a[4][0] for a in socket.getaddrinfo(h, 443, socket.AF_INET)}))))
        except Exception as e:
            out('%s -> resolve failed: %r' % (h, e))
    out('')
    out('## TCP connects from this runner (3 tries each, 5s timeout)')
    targets = [(PROD_IP, 443, 'prod https'), (PROD_IP, 80, 'prod http'), (PROD_IP, 22, 'prod ssh'),
               ('178.159.252.109', 53, 'control: ns1.activeby.net tcp/53 (same provider)'),
               ('1.1.1.1', 443, 'control: Cloudflare 443')]
    for ip, port, label in targets:
        res = []
        for _ in range(3):
            res.append('%s %dms' % tcp(ip, port))
            time.sleep(1)
        out('%s:%d  %s: %s' % (ip, port, label, ' | '.join(res)))
    out('')
    out('## Same check from independent nodes (check-host.net, tcp %s:443)' % PROD_IP)
    try:
        r = http_json('https://check-host.net/check-tcp?host=%s:443&max_nodes=8' % PROD_IP)
        rid = r.get('request_id')
        nodes = r.get('nodes', {})
        res = {}
        for _ in range(6):
            time.sleep(4)
            res = http_json('https://check-host.net/check-result/%s' % rid)
            if all(v is not None for v in res.values()):
                break
        ok = bad = 0
        for node in sorted(res):
            v = res[node]
            info = nodes.get(node, [None, None, None, None])
            where = '%s/%s' % (info[1], info[2]) if isinstance(info, list) and len(info) > 2 else ''
            if v is None:
                out('%-14s %-22s no result yet' % (node, where))
                continue
            first = v[0] if v else {}
            if isinstance(first, dict) and 'time' in first:
                ok += 1
                out('%-14s %-22s OPEN %.0fms' % (node, where, first['time'] * 1000))
            else:
                bad += 1
                err = first.get('error') if isinstance(first, dict) else first
                out('%-14s %-22s FAIL %s' % (node, where, err or 'connection failed/timed out'))
        out('Summary: %d nodes open, %d failed (permalink https://check-host.net/check-report/%s)' % (ok, bad, rid))
    except Exception as e:
        out('check-host.net unavailable: %r' % e)
    out('')
    out('## Route to %s (best effort, TCP/443)' % PROD_IP)
    tr = shutil.which('traceroute')
    if tr:
        out(run(['sudo', '-n', tr, '-T', '-p', '443', '-n', '-m', '18', '-w', '1', '-q', '1', PROD_IP], 45))
    elif shutil.which('tracepath'):
        out(run(['tracepath', '-n', '-m', '18', PROD_IP], 45))
    else:
        out('no traceroute/tracepath on this runner')
    name = 'tcp-evidence-%s' % now.strftime('%Y%m%dT%H%M%SZ')
    path = os.path.join(OUT, name + '.txt')
    with open(path, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    setout(evidence=1, evidence_file=path, evidence_name=name)


if __name__ == '__main__':
    main()
