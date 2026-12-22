"""End to end checks of the command line tool against files and sockets built here."""
import random, socket, struct, subprocess, sys, tempfile, time, os
EXE = sys.argv[1]
rng = random.Random(4)
tmp = tempfile.mkdtemp()
TABLES = [[(f"field_{t}_{i}", 4 * i, 4, rng.choice([0, 1, 8, 16, -100, 32]), i % 3) for i in range(n)]
          for t, n in enumerate([71, 70, 78, 13, 7])]
W = [270000] + [200 + rng.randrange(60000) for _ in range(255)]

def pe(machine, wide, stride, tables, layout_mem):
    e = '>' if machine == 0x1F2 else '<'
    base = 0x140000000 if wide else 0x82000000 if e == '>' else 0x400000
    va, raw = 0x2000, 0x2000 if layout_mem else 0x400
    names, blob, fix = {}, bytearray(b'\0' * 16), []
    for t in tables:
        for f in t:
            if f[0] not in names:
                names[f[0]] = len(blob); blob += f[0].encode() + b'\0'
    while len(blob) % 8: blob += b'\0'
    blob += b'\xff' * 32
    for t in tables:
        for name, off, size, bits, hints in t:
            r = struct.pack(e + ('Q' if wide else 'I'), base + va + names[name])
            r += struct.pack(e + 'IIi', off, size, bits) + bytes([hints, 0, 0, 0])
            blob += r + b'\0' * (stride - len(r))
        blob += b'\xff' * 32
    blob += struct.pack(e + '256i', *W) + b'\xff' * 32
    opt = 240 if wide else 224
    o = bytearray(opt); o[:2] = struct.pack('<H', 0x20B if wide else 0x10B)
    if wide: o[24:32] = struct.pack('<Q', base)
    else: o[28:32] = struct.pack('<I', base)
    h = bytearray(b'MZ' + b'\0' * 58 + struct.pack('<I', 64))
    h += b'PE\0\0' + struct.pack('<HHIIIHH', machine, 1, 0, 0, 0, opt, 0) + o
    h += b'.rdata\0\0' + struct.pack('<IIII', len(blob), va, len(blob), raw if e == '<' or not layout_mem else 0x400) + b'\0' * 16
    return bytes(h) + b'\0' * (raw - len(h)) + bytes(blob)

def run(*a, ok=True):
    r = subprocess.run([EXE, *a], capture_output=True, text=True)
    assert (r.returncode == 0) == ok, r
    return r.stdout + r.stderr
def save(name, data):
    p = os.path.join(tmp, name); open(p, 'wb').write(data); return p

steam = save('steam.exe', pe(0x14C, False, 20, TABLES, False))
store = save('store.exe', pe(0x8664, True, 24, TABLES, False))
dev = save('dev.exe', pe(0x14C, False, 28, TABLES, False))
xbox = save('xbox.exe', pe(0x1F2, False, 20, TABLES, True))
xdisk = save('xdisk.exe', pe(0x1F2, False, 20, TABLES, False))
wfile = os.path.join(tmp, 'w.txt')
for f in (steam, store, dev, xbox, xdisk):
    out = run('scan', f, wfile)
    assert '5 possible field tables' in out and '1 possible Huffman' in out, out
    assert list(map(int, open(wfile).read().split())) == W
    out = run('compare', steam, f)
    assert out.count('identical') == 6 and 'DIFF' not in out, out
changed = [list(t) for t in TABLES]
changed[1][5] = changed[1][5][:3] + (9, 1)
out = run('compare', steam, save('odd.exe', pe(0x1F2, False, 20, changed, True)))
assert out.count('DIFFERENT') == 1 and '[5] field_1_5' in out, out
assert 'still packed' in run('scan', save('a.xex', b'XEX2' + b'\0' * 99), ok=False)

# a captured 360 join, in both capture formats
body = b'2joinParty\0' + struct.pack('>IIIQBHIB', 0x82A, 0xCAFE1234, 7, 1, 255, 0, 99, 1) + struct.pack('>BIf', 1, 5, 0) + b'\x01' + struct.pack('>Q', 9)
pkt = struct.pack('>I', 0xFFFFFFFF) + body
env = struct.pack('>HHB', len(pkt) + 3, 0x457, 0x40) + pkt
udp = struct.pack('>HHHH', 31000, 31000, 8 + len(env), 0) + env
ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([10, 0, 0, 2]), bytes([10, 0, 0, 3])) + udp
eth = b'\0' * 12 + b'\x08\0' + ip
p1 = struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack('<IIII', 0, 0, len(eth), len(eth)) + eth
pad = eth + b'\0' * (-len(eth) % 4)
blk = lambda t, b: struct.pack('<II', t, len(b) + 12) + b + struct.pack('<I', len(b) + 12)
p2 = blk(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1)) + blk(1, struct.pack('<HHI', 1, 0, 0)) + blk(6, struct.pack('<IIIII', 0, 0, 0, len(eth), len(eth)) + pad)
for n, d in (('a.pcap', p1), ('a.pcapng', p2)):
    out = run('inspect', save(n, d))
    assert 'protocol=0x82a checksum=0xcafe1234' in out, out

# live relay
def pc_env(p):
    s = sum(struct.unpack(f'>{len(p) // 2}H', p[:len(p) // 2 * 2])) + (p[-1] if len(p) % 2 else 0)
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return struct.pack('<HB', 0x457, 0x40) + p + struct.pack('<H', ~s & 0xFFFF)
host = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); host.bind(('127.0.0.1', 0)); host.settimeout(3)
free = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); free.bind(('127.0.0.1', 0)); port = free.getsockname()[1]; free.close()
r = subprocess.Popen([EXE, 'relay', f'listen=127.0.0.1:{port}', f'host=127.0.0.1:{host.getsockname()[1]}', f'weights={wfile}', 'checksum=0xCAFE1234', 'protocol=0x82a'], stdout=subprocess.DEVNULL)
try:
    time.sleep(.5)
    ports = set()
    for i in range(2):
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.settimeout(3)
        c.sendto(pc_env(b'\xff\xff\xff\xffconnect "\\protocol\\2091\\netfieldchk\\1\\challenge\\7\\qport\\9"\0'), ('127.0.0.1', port))
        d, a = host.recvfrom(2048); ports.add(a[1])
        assert b'\\protocol\\2090\\netfieldchk\\-889318860"' in d and b'qport' not in d, d
        assert struct.unpack('>H', d[:2])[0] == len(d) - 2
        p = b'\xff\xff\xff\xffconnectResponse\0'
        host.sendto(struct.pack('>HHB', len(p) + 3, 0x457, 4) + p, a)
        assert c.recvfrom(2048)[0][3:-2] == p
    assert len(ports) == 2, 'each client needs its own port'
finally:
    r.kill()
print('tool checks passed')
