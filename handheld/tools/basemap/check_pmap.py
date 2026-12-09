import struct, sys, collections
d = open(sys.argv[1], 'rb').read()
assert d[:4] == b'PMAP'
lv = [struct.unpack_from('<iiII', d, 44 + 16 * l) for l in range(d[5])]
def var(p):
    v = s = 0
    while True:
        b = d[p]; p += 1; v |= (b & 0x7f) << s; s += 7
        if not b & 0x80: return v, p
for l, (dlat, dlon, off, n) in enumerate(lv):
    kinds = collections.Counter(); pts = 0; big = 0
    for i in range(n):
        r, c, o, ln = struct.unpack_from('<iiII', d, off + 16 * i); big = max(big, ln); p = o; end = o + ln
        while p < end:
            k = d[p]; p += 1; kinds[k] += 1
            if k <= 9:
                m, p = var(p); pts += m
                for _ in range(2 * m): _, p = var(p)
            elif k <= 22:
                rings = d[p]; p += 1
                for _ in range(rings):
                    m, p = var(p); pts += m
                    for _ in range(2 * m): _, p = var(p)
            elif k == 30:
                p += 6 + d[p + 5]
            else:
                raise SystemExit('bad kind %d' % k)
        assert p == end
    print('level', l, 'tiles', n, 'points', pts, 'largest tile', big, dict(sorted(kinds.items())))
