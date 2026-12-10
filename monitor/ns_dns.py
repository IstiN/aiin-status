"""Minimal stdlib DNS client (UDP + TCP) used by the NS probes and the evidence
collector. No third-party packages: it must run on a bare ubuntu-latest runner.
"""
import random
import socket
import struct
import time

TYPES = {'A': 1, 'NS': 2, 'CNAME': 5, 'SOA': 6, 'TXT': 16, 'AAAA': 28, 'DS': 43, 'DNSKEY': 48}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}


def _encode(name):
    out = b''
    for part in name.strip('.').split('.'):
        out += bytes([len(part)]) + part.encode()
    return out + b'\0'


def _read_name(d, o):
    labels, jumped, end, hops = [], False, o, 0
    while True:
        n = d[o]
        if n == 0:
            o += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | d[o + 1]
            if not jumped:
                end = o + 2
            jumped = True
            o = ptr
            hops += 1
            if hops > 50:
                raise ValueError('compression loop')
            continue
        labels.append(d[o + 1:o + 1 + n].decode(errors='replace'))
        o += 1 + n
    return '.'.join(labels), (end if jumped else o)


def _parse(d):
    ident, flags, qd, an, ns, ar = struct.unpack('>HHHHHH', d[:12])
    o = 12
    for _ in range(qd):
        _, o = _read_name(d, o)
        o += 4
    sections = {'answer': [], 'authority': [], 'additional': []}
    for sec, count in (('answer', an), ('authority', ns), ('additional', ar)):
        for _ in range(count):
            name, o = _read_name(d, o)
            rtype, _cls, ttl, rdlen = struct.unpack('>HHIH', d[o:o + 10])
            o += 10
            rd = d[o:o + rdlen]
            if rtype == 1 and rdlen == 4:
                text = '.'.join(str(b) for b in rd)
            elif rtype == 28 and rdlen == 16:
                text = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype in (2, 5):
                text = _read_name(d, o)[0]
            elif rtype == 6:
                mname, p = _read_name(d, o)
                rname, p = _read_name(d, p)
                serial, refresh, retry, expire, minimum = struct.unpack('>IIIII', d[p:p + 20])
                text = '%s %s %d %d %d %d %d' % (mname, rname, serial, refresh, retry, expire, minimum)
            else:
                text = '(%s, %d bytes)' % (TYPE_NAMES.get(rtype, 'type%d' % rtype), rdlen)
            o += rdlen
            if rtype != 41:  # skip the OPT pseudo-record
                sections[sec].append({'name': name, 'type': TYPE_NAMES.get(rtype, 'type%d' % rtype), 'ttl': ttl, 'data': text})
    return ident, flags, sections


def query(ip, name, qtype='A', proto='udp', timeout=3.0, rd=False):
    """One query. Never raises. Returns a dict:
    result: NOERROR / SERVFAIL / REFUSED / NXDOMAIN / ... / timeout / error:<why>
    rcode, aa, tc, ms (wall time incl. TCP handshake), answer/authority/additional
    record lists, serial (SOA serial when the answer has one).
    """
    res = {'result': 'error:unknown', 'rcode': None, 'aa': False, 'tc': False, 'ms': None,
           'answer': [], 'authority': [], 'additional': [], 'serial': None}
    ident = random.randint(0, 65535)
    msg = struct.pack('>HHHHHH', ident, 0x0100 if rd else 0, 1, 0, 0, 0) + _encode(name) + struct.pack('>HH', TYPES[qtype], 1)
    fam = socket.AF_INET6 if ':' in ip else socket.AF_INET
    start = time.monotonic()
    deadline = start + timeout
    s = None
    try:
        s = socket.socket(fam, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
        s.settimeout(timeout)
        if proto == 'tcp':
            s.connect((ip, 53))
            s.settimeout(max(0.05, deadline - time.monotonic()))
            s.sendall(struct.pack('>H', len(msg)) + msg)
            hdr = b''
            while len(hdr) < 2:
                chunk = s.recv(2 - len(hdr))
                if not chunk:
                    raise ConnectionResetError('closed before length')
                hdr += chunk
            n = struct.unpack('>H', hdr)[0]
            data = b''
            while len(data) < n:
                s.settimeout(max(0.05, deadline - time.monotonic()))
                chunk = s.recv(n - len(data))
                if not chunk:
                    raise ConnectionResetError('closed mid-answer')
                data += chunk
        else:
            s.sendto(msg, (ip, 53))
            while True:
                s.settimeout(max(0.05, deadline - time.monotonic()))
                data, _ = s.recvfrom(4096)
                if len(data) >= 2 and struct.unpack('>H', data[:2])[0] == ident:
                    break
        res['ms'] = round((time.monotonic() - start) * 1000, 1)
        _, flags, sec = _parse(data)
        res['rcode'] = flags & 15
        res['aa'] = bool(flags & 0x400)
        res['tc'] = bool(flags & 0x200)
        res.update(sec)
        res['result'] = RCODES.get(res['rcode'], 'RCODE%d' % res['rcode'])
        for rr in res['answer']:
            if rr['type'] == 'SOA':
                res['serial'] = int(rr['data'].split()[2])
    except (socket.timeout, TimeoutError):
        res['result'] = 'timeout'
        res['ms'] = round((time.monotonic() - start) * 1000, 1)
    except Exception as e:  # reset, refused, unreachable, malformed
        res['result'] = 'error:' + type(e).__name__
        res['ms'] = round((time.monotonic() - start) * 1000, 1)
    finally:
        if s is not None:
            s.close()
    return res
