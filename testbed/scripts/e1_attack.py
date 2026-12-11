#!/usr/bin/env python3
"""E1: what an observer holding the subscriber key K learns from captured N2 traffic.

  e1_attack.py PCAP K_HEX OPC_HEX IMSI [--db N]

For every NAS Authentication Request in the capture:
  * plain AUTN (16 B): recompute AK = f5(K, RAND), SQN, and check f1 -> identified;
    derive CK, IK, K_AUSF, K_SEAF, K_AMF, K_NASint (TS 33.501 Annex A) and verify
    the NIA2 MAC of the next Security Mode Command -> session keys recovered;
    read the 5G-GUTI from the Registration Accept and check its MAC too.
  * shielded challenge (60 B, PQ-R-AKA++): there is no AUTN to test; report it.
With --db N, also time the identification against a database of N keys
(kholder_id, C/AES-NI) for that challenge.
Validated against TS 35.208 test set 1 (--selftest).
"""
import hmac, hashlib, struct, subprocess, sys, os, json
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

HERE = os.path.dirname(os.path.abspath(__file__))

def aes(k, b):
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return e.update(b) + e.finalize()

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def rot(b, r):
    return b[r:] + b[:r]

C = [bytes(15) + bytes([i]) for i in (0, 1, 2, 4, 8)]  # c1..c5
R = [8, 0, 4, 8, 12]                                     # r1..r5 (bytes)

def milenage(k, opc, rand, sqn=None, amf=None):
    temp = aes(k, xor(rand, opc))
    out = {}
    o2 = xor(aes(k, xor(rot(xor(temp, opc), R[1]), C[1])), opc)
    out['res'], out['ak'] = o2[8:16], o2[0:6]
    out['ck'] = xor(aes(k, xor(rot(xor(temp, opc), R[2]), C[2])), opc)
    out['ik'] = xor(aes(k, xor(rot(xor(temp, opc), R[3]), C[3])), opc)
    if sqn is not None:
        in1 = sqn + amf + sqn + amf
        o1 = xor(aes(k, xor(temp, xor(rot(xor(in1, opc), R[0]), C[0]))), opc)
        out['mac_a'] = o1[:8]
    return out

def kdf(key, fc, *params):
    s = bytes([fc])
    for p in params:
        s += p + struct.pack('>H', len(p))
    return hmac.new(key, s, hashlib.sha256).digest()

def nia2(key, count, bearer, direction, msg):
    c = CMAC(algorithms.AES(key))
    c.update(struct.pack('>I', count) + bytes([(bearer << 3) | (direction << 2), 0, 0, 0]) + msg)
    return c.finalize()[:4]

def selftest():
    k = bytes.fromhex('465b5ce8b199b49faa5f0a2ee238a6bc')
    opc = bytes.fromhex('cd63cb71954a9f4e48a5994e37a02baf')
    rand = bytes.fromhex('23553cbe9637a89d218ae64dae47bf35')
    m = milenage(k, opc, rand, bytes.fromhex('ff9bb4d0b607'), bytes.fromhex('b9b9'))
    ok = (m['mac_a'].hex() == '4a9ffac354dfafb3' and m['res'].hex() == 'a54211d5e3ba50bf'
          and m['ck'].hex() == 'b40ba9a3c58b2a05bbf0d987b21bf8cb'
          and m['ik'].hex() == 'f769bcd751044604127672711c6d3441' and m['ak'].hex() == 'aa689c648370')
    print('selftest TS 35.208 set 1:', 'PASS' if ok else 'FAIL')
    return ok

# ---------------- minimal pcap / SCTP / NAS extraction ----------------
def sctp_payloads(path):
    d = open(path, 'rb').read()
    magic = struct.unpack('<I', d[:4])[0]
    le = magic in (0xa1b2c3d4, 0xa1b23c4d)
    E = '<' if le else '>'
    linktype = struct.unpack(E + 'I', d[20:24])[0]
    off, n = 24, 0
    while off + 16 <= len(d):
        ts, tus, incl, orig = struct.unpack(E + 'IIII', d[off:off + 16])
        pkt = d[off + 16: off + 16 + incl]
        off += 16 + incl
        n += 1
        if linktype == 1:      # Ethernet
            eth = 14
            if pkt[12:14] != b'\x08\x00':
                continue
            ip = pkt[eth:]
        elif linktype == 113:  # Linux SLL
            ip = pkt[16:]
        elif linktype == 276:  # Linux SLL2
            ip = pkt[20:]
        else:
            ip = pkt
        if not ip or ip[0] >> 4 != 4 or ip[9] != 132:
            continue
        ihl = (ip[0] & 15) * 4
        src, dst = ip[12:16], ip[16:20]
        sc = ip[ihl:]
        p = 12
        while p + 4 <= len(sc):
            ctype, flags, clen = sc[p], sc[p + 1], struct.unpack('>H', sc[p + 2:p + 4])[0]
            if clen < 4:
                break
            if ctype == 0:
                yield ts + tus / 1e6, sc[p + 16:p + clen]
            p += (clen + 3) & ~3

def nas_messages(path):
    """yield (t, kind, fields) for NAS messages of interest found in NGAP payloads"""
    for t, pl in sctp_payloads(path):
        i = 0
        while True:
            i = pl.find(b'\x7e', i)
            if i < 0:
                break
            hdr = pl[i:i + 3]
            # plain Authentication Request: 7e 00 56 ngKSI ABBA(02 xx xx) 21 RAND 20 len AUTN
            if hdr == b'\x7e\x00\x56' and pl[i + 7:i + 8] == b'\x21':
                rand = pl[i + 8:i + 24]
                if pl[i + 24] == 0x20:
                    alen = pl[i + 25]
                    yield t, 'authreq', {'rand': rand, 'autn': pl[i + 26:i + 26 + alen], 'autn_len': alen}
            # integrity-protected DL NAS (SHT 3 for SMC, 1/2/4 otherwise): 7e SHT MAC(4) SQN || 7e 00 type ...
            elif pl[i + 1:i + 2] in (b'\x01', b'\x02', b'\x03', b'\x04') and pl[i + 7:i + 8] == b'\x7e':
                ln = pl[i - 1] if i > 0 else 0
                msg = pl[i:i + ln] if 7 < ln <= len(pl) - i else pl[i:]
                inner_type = msg[9] if len(msg) > 9 else None
                yield t, 'prot', {'sht': msg[1], 'mac': msg[2:6], 'sqn': msg[6], 'body': msg[6:],
                                  'inner': inner_type}
            i += 1

def guti_from_accept(body):
    """5G-GUTI IE (IEI 0x77) in a Registration Accept body (SQN || 7e 00 42 ...)"""
    j = body.find(b'\x77\x00\x0b')
    if j < 0:
        return None
    return body[j + 3:j + 3 + 11].hex()

def attack(pcap, k, opc, imsi, db=0, mcc='001', mnc='001'):
    snn = ('5G:mnc%s.mcc%s.3gppnetwork.org' % (mnc, mcc)).encode()
    res = []
    cur = None
    for t, kind, f in nas_messages(pcap):
        if kind == 'authreq':
            if cur:
                res.append(cur)
            cur = {'t': t, 'autn_len': f['autn_len'], 'rand': f['rand'].hex()}
            if f['autn_len'] != 16:
                cur.update(identified=False, reason='AUTN shielded (no K-recognisable value on the air)')
                continue
            autn = f['autn']
            m = milenage(k, opc, f['rand'])
            sqn = xor(autn[:6], m['ak'])
            m1 = milenage(k, opc, f['rand'], sqn, autn[6:8])
            cur['identified'] = m1['mac_a'] == autn[8:16]
            if not cur['identified']:
                cur['reason'] = 'MAC-A mismatch (not this subscriber)'
                continue
            kausf = kdf(m['ck'] + m['ik'], 0x6A, snn, xor(sqn, m['ak']))
            kseaf = kdf(kausf, 0x6C, snn)
            kamf = kdf(kseaf, 0x6D, imsi.encode(), b'\x00\x00')
            cur['k_nasint'] = kdf(kamf, 0x69, b'\x02', b'\x02')[16:]
            cur['k_nasenc'] = kdf(kamf, 0x69, b'\x01', b'\x02')[16:]
            if db:
                out = subprocess.run([os.path.join(HERE, 'kholder_id'), str(db), f['rand'].hex(), autn.hex(),
                                      k.hex(), opc.hex(), '3'], capture_output=True, text=True).stdout
                cur['db'] = out.strip()
        elif kind == 'prot' and cur and cur.get('k_nasint'):
            ok = nia2(cur['k_nasint'], f['sqn'], 1, 1, f['body']) == f['mac']
            if f['inner'] == 0x5d and 'smc_mac_ok' not in cur:
                cur['smc_mac_ok'] = ok
            elif f['inner'] == 0x42 and 'accept_mac_ok' not in cur:
                cur['accept_mac_ok'] = ok
                if ok:
                    cur['guti'] = guti_from_accept(f['body'])
    if cur:
        res.append(cur)
    for r in res:
        r.pop('k_nasint', None)
        r.pop('k_nasenc', None)
    return res

if __name__ == '__main__':
    if '--selftest' in sys.argv:
        sys.exit(0 if selftest() else 1)
    pcap, k, opc, imsi = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), sys.argv[4]
    db = int(sys.argv[sys.argv.index('--db') + 1]) if '--db' in sys.argv else 0
    for r in attack(pcap, k, opc, imsi, db):
        print(json.dumps(r))
