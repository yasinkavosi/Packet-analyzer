#!/usr/bin/env python3
"""
pcap_check.py - بررسی ساده فایل pcapng (فقط کتابخانه استاندارد پایتون)
اجرا:  python pcap_check.py 12345.pcapng
محدودیت‌ها: فقط pcapng با Ethernet؛ IPv4/TCP/UDP/ICMP/ARP. IPv6 تحلیل نمی‌شود.
"""
import struct, socket, sys, collections

def read_pcapng(path):
    f = open(path, 'rb').read()
    pos, endian, ifaces, pkts = 0, '<', [], []
    while pos + 12 <= len(f):
        if f[pos:pos+4] == b'\x0a\x0d\x0d\x0a':
            endian = '<' if f[pos+8:pos+12] == b'\x4d\x3c\x2b\x1a' else '>'
        bt, bl = struct.unpack(endian + 'II', f[pos:pos+8])
        body = f[pos+8:pos+bl-4]
        if bt == 1:  # Interface Description Block
            lt = struct.unpack(endian + 'H', body[:2])[0]
            opts, o, tsr = body[8:], 0, 6
            while o + 4 <= len(opts):
                c, l = struct.unpack(endian + 'HH', opts[o:o+4])
                if c == 0: break
                if c == 9: tsr = opts[o+4]
                o += 4 + ((l + 3) // 4) * 4
            ifaces.append((lt, tsr))
        elif bt == 6:  # Enhanced Packet Block
            iid, th, tl, cl, ol = struct.unpack(endian + 'IIIII', body[:20])
            ts = ((th << 32) | tl) / (10 ** (ifaces[iid][1] & 0x7f))
            pkts.append((ts, body[20:20+cl]))
        pos += bl
    return pkts

ip  = lambda b: socket.inet_ntoa(b)
mac = lambda b: ':'.join('%02x' % x for x in b)

def main(path):
    pk = read_pcapng(path)
    t0 = pk[0][0]
    print(f'packets={len(pk)}  duration={pk[-1][0]-t0:.1f}s')

    arp_req = collections.Counter(); arp_rep = set()
    icmp = []; syn = collections.Counter(); synack = collections.Counter()
    rst = collections.Counter(); keepalive = collections.Counter()
    retrans = collections.Counter(); seen = collections.defaultdict(set)
    maxseq = collections.defaultdict(int)
    dns_q = dns_r = 0; dns_rcode = collections.Counter()
    ipmac = collections.defaultdict(set); zerowin = 0

    for n, (ts, d) in enumerate(pk, 1):
        if len(d) < 14: continue
        et = struct.unpack('>H', d[12:14])[0]; off = 14
        if et == 0x8100:
            et = struct.unpack('>H', d[16:18])[0]; off = 18
        if et == 0x0806:
            op = struct.unpack('>H', d[off+6:off+8])[0]
            sip, tip = ip(d[off+14:off+18]), ip(d[off+24:off+28])
            if op == 1: arp_req[(sip, tip)] += 1
            else: arp_rep.add(sip)
            continue
        if et != 0x0800: continue
        ihl = (d[off] & 15) * 4
        tl = struct.unpack('>H', d[off+2:off+4])[0]
        p = d[off+9]; s = ip(d[off+12:off+16]); t = ip(d[off+16:off+20])
        ipmac[s].add(mac(d[6:12])); q = off + ihl
        if p == 1:
            icmp.append((n, ts-t0, s, t, d[q], d[q+1], ip(d[q+8+16:q+8+20]) if len(d) > q+28 else ''))
        elif p == 6:
            sp, dp, seq, ack, doff, fg, win = struct.unpack('>HHIIBBH', d[q:q+16])
            pl = tl - ihl - (doff >> 4) * 4; k = (s, sp, t, dp)
            if fg & 2 and not fg & 16: syn[(s, t, dp)] += 1
            if fg & 2 and fg & 16: synack[(t, s, sp)] += 1
            if fg & 4: rst[s] += 1
            if win == 0 and not fg & 6: zerowin += 1
            if pl > 0 and not fg & 2:
                # keepalive = 0/1 بایت با seq = بایت قبلی ، نه ریتریسمیت واقعی
                if pl == 1 and seq + 1 == maxseq[k]:
                    keepalive[k] += 1
                elif (seq, pl) in seen[k]:
                    retrans[k] += 1
                seen[k].add((seq, pl)); maxseq[k] = max(maxseq[k], seq + pl)
        elif p == 17:
            sp, dp = struct.unpack('>HH', d[q:q+4])
            if 53 in (sp, dp) and len(d) >= q + 20:
                fl = struct.unpack('>H', d[q+10:q+12])[0]
                if fl >> 15: dns_r += 1; dns_rcode[fl & 15] += 1
                else: dns_q += 1

    print('\n[ICMP redirect(5) / time-exceeded(11) / unreachable(3)]')
    for n, t, s, dst, ty, co, inner in icmp:
        print(f'  frame {n} t={t:.2f}s {s} -> {dst} type={ty} code={co} inner_dst={inner}')

    print('\n[ARP بی‌جواب]')
    for (sip, tip), c in arp_req.most_common():
        if tip not in arp_rep and c >= 5:
            print(f'  {sip} -> who-has {tip}: {c} requests, no reply')

    print('\n[SYN بدون SYN-ACK]')
    for k, v in syn.items():
        if v > synack.get(k, 0): print(f'  {k[0]} -> {k[1]}:{k[2]}  syn={v} synack={synack.get(k,0)}')

    print('\n[TCP]')
    print('  retransmissions واقعی:', sum(retrans.values()), retrans.most_common(5))
    print('  keepalive probes     :', sum(keepalive.values()), keepalive.most_common(3))
    print('  zero-window          :', zerowin)
    print('  RST by sender        :', rst.most_common(5))

    print('\n[DNS]')
    print(f'  queries={dns_q} responses={dns_r} rcodes={dict(dns_rcode)}')

    print('\n[IP با چند MAC]', {k: v for k, v in ipmac.items() if len(v) > 1} or 'ندارد')

if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '12345.pcapng')
