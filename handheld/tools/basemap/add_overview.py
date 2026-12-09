#!/usr/bin/env python3
"""Fügt einer PMAP-Datei (2 Ebenen) eine dritte, sehr leichte Fern-Ebene hinzu (Handheld >= 0.7.0, ab 640 m/px).

Ebene 2 nutzt das Kachelraster von Ebene 1 (0.32 x 0.512 Grad), behält aber nur:
  Autobahn/Fernstraße (Art 1, 2), Flüsse/Kanäle (8), große Seen (Art 20 mit großer Ausdehnung),
  Städte (Ort-Klasse 0, 1). Punkte werden auf ~300 m ausgedünnt.
Aufruf: add_overview.py in.pmap out.pmap   (in == out ist erlaubt, schreibt über .tmp)
"""
import os, struct, sys

THIN = 1300         # Mindestabstand ausgedünnter Punkte in Kachel-Einheiten (1 Einheit ~0.55 m, 1300 ~ 700 m)
MIN_WATER = 2500    # See: Ausdehnung mindestens ~1.4 km (Kachel-Einheiten)
KEEP_LINES = {1, 8}
MIN_RIVER = 14000   # Fluss-/Kanalstück mindestens ~7 km (Kachel-Einheiten, Manhattan)
KEEP_PLACES = {0, 1}


def var(d, p):
    v = s = 0
    while True:
        b = d[p]; p += 1; v |= (b & 0x7f) << s; s += 7
        if not b & 0x80:
            return v, p


def varint(v, out):
    while True:
        b = v & 0x7f; v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b); return


def zz(v):
    return (v << 1) ^ (v >> 31) if v < 0 else v << 1


def unzz(v):
    return (v >> 1) ^ -(v & 1)


def read_pts(d, p):
    n, p = var(d, p)
    pts = []
    x = y = 0
    for i in range(n):
        a, p = var(d, p); b, p = var(d, p)
        if i == 0:
            x, y = a, b
        else:
            x += unzz(a); y += unzz(b)
        pts.append((x, y))
    return pts, p


def enc_pts(pts, out):
    varint(len(pts), out)
    px = py = 0
    for i, (x, y) in enumerate(pts):
        if i == 0:
            varint(x, out); varint(y, out)
        else:
            varint(zz(x - px), out); varint(zz(y - py), out)
        px, py = x, y


def thin(pts, closed=False):
    if len(pts) <= 2:
        return pts
    out = [pts[0]]
    for q in pts[1:-1]:
        if abs(q[0] - out[-1][0]) + abs(q[1] - out[-1][1]) >= THIN:
            out.append(q)
    out.append(pts[-1])
    return out


def filter_tile(d, p, end):
    out = bytearray()
    while p < end:
        k = d[p]; p += 1
        if k <= 9:
            pts, p = read_pts(d, p)
            if k == 8 and sum(abs(b[0] - a[0]) + abs(b[1] - a[1]) for a, b in zip(pts, pts[1:])) < MIN_RIVER:
                continue                              # nur lange Flussstücke
            if k in KEEP_LINES:
                t = thin(pts)
                if len(t) >= 2:
                    out.append(k); enc_pts(t, out)
        elif k <= 22:
            rings = d[p]; p += 1
            rr = []
            for _ in range(rings):
                pts, p = read_pts(d, p); rr.append(pts)
            if k == 20 and rr:
                xs = [x for x, _ in rr[0]]; ys = [y for _, y in rr[0]]
                if max(xs) - min(xs) >= MIN_WATER or max(ys) - min(ys) >= MIN_WATER:
                    keep = [thin(r) for r in rr]
                    keep = [r for r in keep if len(r) >= 3][:255]
                    if keep:
                        out.append(20); out.append(len(keep))
                        for r in keep:
                            enc_pts(r, out)
        elif k == 30:
            ln = 6 + d[p + 5]
            if d[p] in KEEP_PLACES:
                out.append(30); out += d[p:p + ln]
            p += ln
        else:
            raise SystemExit('bad kind %d' % k)
    return bytes(out)


def main(src, dst):
    d = open(src, 'rb').read()
    assert d[:4] == b'PMAP' and d[4] == 1
    nl = d[5]
    if nl == 3:
        print('schon 3 Ebenen:', src)
        if src != dst:
            open(dst, 'wb').write(d)
        return
    assert nl == 2
    levels = [struct.unpack_from('<iiII', d, 44 + 16 * l) for l in range(2)]
    tiles = []   # pro Ebene: [(r, c, bytes)]
    for dlat, dlon, off, n in levels:
        lst = []
        for i in range(n):
            r, c, o, ln = struct.unpack_from('<iiII', d, off + 16 * i)
            lst.append((r, c, d[o:o + ln]))
        tiles.append(lst)
    far = []
    for r, c, raw in tiles[1]:
        f = filter_tile(raw, 0, len(raw))
        if f:
            far.append((r, c, f))
    tiles.append(far)
    levels.append((levels[1][0], levels[1][1], 0, 0))
    head = bytearray(d[:44]); head[5] = 3
    hdr_len = 44 + 16 * 3
    idx_len = sum(16 * len(t) for t in tiles)
    data0 = hdr_len + idx_len
    out = bytearray(head)
    idx = bytearray(); data = bytearray()
    idx_off = hdr_len
    for l, lst in enumerate(tiles):
        out += struct.pack('<iiII', levels[l][0], levels[l][1], idx_off, len(lst))
        idx_off += 16 * len(lst)
        for r, c, raw in sorted(lst, key=lambda t: (t[0], t[1])):
            idx += struct.pack('<iiII', r, c, data0 + len(data), len(raw))
            data += raw
    out += idx + data
    tmp = dst + '.tmp'
    open(tmp, 'wb').write(out); os.replace(tmp, dst)
    print('%s: Fern-Ebene %d Kacheln, %d B (Ebene 1: %d B), Datei %d -> %d B' % (
        os.path.basename(dst), len(far), sum(len(t[2]) for t in far), sum(len(t[2]) for t in tiles[1]), len(d), len(out)))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
