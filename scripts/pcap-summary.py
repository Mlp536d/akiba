"""Summarise a pktmon capture per phase: remote endpoints and DNS queries.
Usage: python scripts/pcap-summary.py run/capture-app-<date>/all.pcapng run/capture-app-<date>/phases.csv [rows per phase]
Handles Ethernet frames and Wi-Fi frames (802.11 with LLC/SNAP), as pktmon writes them."""
import struct, sys, collections, datetime, ipaddress

path, phases_csv = sys.argv[1], sys.argv[2]
phases = []
for line in open(phases_csv, encoding='utf-8-sig').read().splitlines()[1:]:
    t, name = line.split(',')
    phases.append((datetime.datetime.fromisoformat(t[:26] + t[27:]).timestamp(), name))

def phase_of(ts):
    cur = 'before'
    for t, n in phases:
        if ts >= t:
            cur = n
    return cur

data = open(path, 'rb').read()
off = 0
tsres = {}
idb = []
le = '<'
pkts = []
while off + 12 <= len(data):
    btype, blen = struct.unpack_from(le + 'II', data, off)
    if btype == 0x0A0D0D0A:
        bom = struct.unpack_from('<I', data, off + 8)[0]
        le = '<' if bom == 0x1A2B3C4D else '>'
        blen = struct.unpack_from(le + 'I', data, off + 4)[0]
        idb = []
    elif btype == 1:
        link = struct.unpack_from(le + 'H', data, off + 8)[0]
        idb.append(link)
    elif btype == 6:
        iface, th, tl, cap, orig = struct.unpack_from(le + 'IIIII', data, off + 8)
        ts = ((th << 32) | tl) / 1e6
        pkts.append((ts, idb[iface] if iface < len(idb) else 1, data[off + 28: off + 28 + cap]))
    off += blen

def dns_name(b, o):
    parts = []
    while o < len(b):
        n = b[o]
        if n == 0 or n >= 0xC0:
            break
        parts.append(b[o + 1:o + 1 + n].decode('ascii', 'replace'))
        o += 1 + n
    return '.'.join(parts)

local = set()
dests = collections.defaultdict(collections.Counter)
dns = collections.defaultdict(collections.Counter)
links = collections.Counter()
for ts, link, p in pkts:
    links[link] += 1
    if link != 1 or len(p) < 14:
        continue
    eth = struct.unpack_from('!H', p, 12)[0]
    o = 14
    snap = p.find(b'\xaa\xaa\x03\x00\x00\x00', 0, 40)
    if eth not in (0x0800, 0x86DD, 0x8100) and snap >= 0:
        eth = struct.unpack_from('!H', p, snap + 6)[0]; o = snap + 8
    if eth == 0x8100:
        eth = struct.unpack_from('!H', p, 16)[0]; o = 18
    if eth == 0x0800:
        ihl = (p[o] & 15) * 4
        proto = p[o + 9]
        src, dst = ipaddress.ip_address(p[o + 12:o + 16]), ipaddress.ip_address(p[o + 16:o + 20])
        o += ihl
    elif eth == 0x86DD:
        proto = p[o + 6]
        src, dst = ipaddress.ip_address(p[o + 8:o + 24]), ipaddress.ip_address(p[o + 24:o + 40])
        o += 40
    else:
        continue
    if proto not in (6, 17) or len(p) < o + 4:
        continue
    sp, dp = struct.unpack_from('!HH', p, o)
    ph = phase_of(ts)
    kind = 'tcp' if proto == 6 else 'udp'
    if src.is_private or src.is_link_local:
        remote, rport, lport = dst, dp, sp
    else:
        remote, rport, lport = src, sp, dp
    if remote.is_multicast or str(remote) == '255.255.255.255' or remote.is_private and rport not in (53,):
        pass
    dests[ph][(kind, str(remote), rport)] += 1
    for port in (53, 5353, 5355, 137):
        if (dp == port or sp == port):
            pay = o + (8 if proto == 17 else (p[o + 12] >> 4) * 4 + 2)
            if len(p) > pay + 12:
                q = dns_name(p, pay + 12)
                dns[ph][(port, str(remote), q)] += 1
print('packets', len(pkts), 'links', dict(links))
for ph in ['before', 'idle', 'direct', 'obfs4', 'snowflake', 'end']:
    print('==', ph, 'destinations', len(dests[ph]))
    for k, v in sorted(dests[ph].items(), key=lambda x: -x[1])[:int(sys.argv[3]) if len(sys.argv) > 3 else 40]:
        print('  ', k, v)
    for k, v in dns[ph].items():
        print('   DNS', k, v)
