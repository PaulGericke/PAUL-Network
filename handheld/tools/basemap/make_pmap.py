#!/usr/bin/env python3
"""PAUL handheld basemap (PMAP v1) from an OSM .pbf (data (c) OpenStreetMap contributors, ODbL).

One file, two levels on a global grid (so files of different states line up):
  level 0 detail   tile 0.04 x 0.064 deg (~4.4 km), for <= 40 m/px
  level 1 overview tile 0.32 x 0.512 deg (~35 km), for >= 80 m/px
File (little endian):
  "PMAP" u8 ver=1 u8 nlevels=2 u16 0 | u32 created | i32 minlat_e6 minlon_e6 maxlat_e6 maxlon_e6 | char name[16]
  per level: i32 dlat_e6 i32 dlon_e6 u32 index_off u32 index_count
  index (sorted by row, col): i32 row i32 col u32 off u32 len   (row = floor(lat/dlat), col = floor(lon/dlon))
Tile = features, coordinates u16 across the tile (0..65535, y = north from the tile's south edge):
  line  kind 1..9 : u8 kind, varint n, n points (first absolute, then zigzag-varint deltas)
  area  kind 20..22: u8 kind, u8 rings, per ring varint n + points as above (even-odd fill)
  place kind 30   : u8 30, u8 class (0 city 1 town 2 village 3 suburb 4 hamlet), u16 x, u16 y, u8 len, name UTF-8
kinds: 1 motorway/trunk 2 primary 3 secondary 4 tertiary 5 minor/residential 6 track 7 rail 8 river/canal 9 stream
       20 water 21 forest 22 residential area
"""
import argparse, math, struct, sys, time
from collections import defaultdict
import osmium
import shapely.wkb
from shapely.geometry import box, LineString, Polygon, MultiPolygon, MultiLineString, GeometryCollection

LEVELS = [(0.04, 0.064), (0.32, 0.512)]
MAXPTS = 2000
ROAD = {'motorway': 1, 'motorway_link': 1, 'trunk': 1, 'trunk_link': 1, 'primary': 2, 'primary_link': 2,
        'secondary': 3, 'secondary_link': 3, 'tertiary': 4, 'tertiary_link': 4, 'unclassified': 5,
        'residential': 5, 'living_street': 5, 'track': 6}
PLACE = {'city': 0, 'town': 1, 'village': 2, 'suburb': 3, 'hamlet': 4}
DEG2_KM2 = 7784.0   # ~ at 51 deg N
# per level: line kinds kept, simplify tolerance (deg), min area (km2) per area kind, place classes
KEEP_LINES = [set(range(1, 10)), {1, 2, 3, 4, 7, 8}]
TOL = [0.00003, 0.0003]
MIN_AREA = [{20: 0.0005, 21: 0.002, 22: 0.002}, {20: 0.05, 21: 0.5, 22: 0.2}]
KEEP_PLACE = [set(range(5)), {0, 1, 2}]


def zz(v):
    return (v << 1) ^ (v >> 31)


def varint(v, out):
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80); v >>= 7
    out.append(v)


class Tiles:
    def __init__(self):
        self.t = [defaultdict(list) for _ in LEVELS]   # level -> (row, col) -> [(order, bytes)]
        self.bbox = [90, 180, -90, -180]

    def grow(self, b):
        self.bbox = [min(self.bbox[0], b[1]), min(self.bbox[1], b[0]), max(self.bbox[2], b[3]), max(self.bbox[3], b[2])]

    @staticmethod
    def cells(level, b):
        dlat, dlon = LEVELS[level]
        for r in range(math.floor(b[1] / dlat), math.floor(b[3] / dlat) + 1):
            for c in range(math.floor(b[0] / dlon), math.floor(b[2] / dlon) + 1):
                yield r, c

    @staticmethod
    def q(level, r, c, coords):
        dlat, dlon = LEVELS[level]
        lat0, lon0 = r * dlat, c * dlon
        pts = []
        for lon, lat in coords:
            x = min(65535, max(0, round((lon - lon0) / dlon * 65535)))
            y = min(65535, max(0, round((lat - lat0) / dlat * 65535)))
            if not pts or pts[-1] != (x, y):
                pts.append((x, y))
        return pts

    @staticmethod
    def enc_pts(pts, out):
        varint(len(pts), out)
        px = py = 0
        for i, (x, y) in enumerate(pts):
            if i == 0:
                varint(x, out); varint(y, out)
            else:
                varint(zz(x - px), out); varint(zz(y - py), out)
            px, py = x, y

    def add_line(self, level, kind, geom):
        g = geom.simplify(TOL[level], preserve_topology=False)
        if g.is_empty:
            return
        for r, c in self.cells(level, g.bounds):
            dlat, dlon = LEVELS[level]
            part = g.intersection(box(c * dlon, r * dlat, (c + 1) * dlon, (r + 1) * dlat))
            for ls in getattr(part, 'geoms', [part]):
                if ls.is_empty or ls.geom_type != 'LineString':
                    continue
                pts = self.q(level, r, c, ls.coords)
                for s in range(0, max(1, len(pts) - 1), MAXPTS - 1):   # split long lines
                    chunk = pts[s:s + MAXPTS]
                    if len(chunk) < 2:
                        continue
                    out = bytearray([kind]); self.enc_pts(chunk, out)
                    self.t[level][(r, c)].append((100 + (10 - kind), bytes(out)))

    def add_area(self, level, kind, geom):
        if geom.area * DEG2_KM2 < MIN_AREA[level][kind]:
            return
        tol = TOL[level]
        g = geom.simplify(tol, preserve_topology=True)
        if g.is_empty:
            return
        dlat, dlon = LEVELS[level]
        for r, c in self.cells(level, g.bounds):
            part = g.intersection(box(c * dlon, r * dlat, (c + 1) * dlon, (r + 1) * dlat))
            for poly in getattr(part, 'geoms', [part]):
                if poly.is_empty or poly.geom_type != 'Polygon' or poly.area * DEG2_KM2 < MIN_AREA[level][kind] / 4:
                    continue
                t = tol
                while True:
                    rings = [self.q(level, r, c, poly.exterior.coords)] + \
                            [self.q(level, r, c, i.coords) for i in poly.interiors]
                    rings = [x for x in rings if len(x) >= 3][:255]
                    if sum(len(x) for x in rings) <= MAXPTS or t > 0.01:
                        break
                    t *= 2; poly = poly.simplify(t, preserve_topology=True)
                    if poly.is_empty or poly.geom_type != 'Polygon':
                        rings = []; break
                if not rings or sum(len(x) for x in rings) > MAXPTS:
                    continue
                out = bytearray([kind, len(rings)])
                for ring in rings:
                    self.enc_pts(ring, out)
                self.t[level][(r, c)].append(({22: 0, 21: 1, 20: 2}[kind], bytes(out)))

    def add_place(self, cls, name, lon, lat):
        raw = name.encode('utf-8')[:40]
        for level in range(len(LEVELS)):
            if cls not in KEEP_PLACE[level]:
                continue
            dlat, dlon = LEVELS[level]
            r, c = math.floor(lat / dlat), math.floor(lon / dlon)
            (x, y), = self.q(level, r, c, [(lon, lat)])
            self.t[level][(r, c)].append((200 + cls, bytes([30, cls]) + struct.pack('<HHB', x, y, len(raw)) + raw))


class H(osmium.SimpleHandler):
    def __init__(self, tiles):
        super().__init__()
        self.tiles, self.wkb, self.n = tiles, osmium.geom.WKBFactory(), 0

    def tick(self):
        self.n += 1
        if self.n % 200000 == 0:
            print('  %d features' % self.n, flush=True)

    def node(self, n):
        p = n.tags.get('place')
        if p in PLACE and n.tags.get('name'):
            self.tiles.add_place(PLACE[p], n.tags['name'], n.location.lon, n.location.lat)

    def way(self, w):
        t = w.tags
        kind = ROAD.get(t.get('highway'))
        if kind is None and t.get('railway') == 'rail' and t.get('service') is None:
            kind = 7
        if kind is None:
            kind = {'river': 8, 'canal': 8, 'stream': 9}.get(t.get('waterway'))
        if kind is None:
            return
        try:
            g = shapely.wkb.loads(self.wkb.create_linestring(w), hex=True)
        except Exception:
            return
        self.tiles.grow(g.bounds); self.tick()
        for level in range(len(LEVELS)):
            if kind in KEEP_LINES[level]:
                self.tiles.add_line(level, kind, g)

    def area(self, a):
        t = a.tags
        kind = None
        if t.get('natural') == 'water' or t.get('landuse') in ('reservoir', 'basin') or t.get('waterway') == 'riverbank':
            kind = 20
        elif t.get('landuse') == 'forest' or t.get('natural') == 'wood':
            kind = 21
        elif t.get('landuse') == 'residential':
            kind = 22
        if kind is None:
            return
        try:
            g = shapely.wkb.loads(self.wkb.create_multipolygon(a), hex=True)
        except Exception:
            return
        if not g.is_valid:
            g = g.buffer(0)
        self.tick()
        for level in range(len(LEVELS)):
            self.tiles.add_area(level, kind, g)


def write(tiles, path, name):
    head_len = 44 + 16 * len(LEVELS)
    body, levels = bytearray(), []
    for level in range(len(LEVELS)):
        index = []
        for key in sorted(tiles.t[level]):
            feats = sorted(tiles.t[level][key], key=lambda f: f[0])
            data = b''.join(f[1] for f in feats)
            index.append((key, len(body), len(data)))
            body += data
        levels.append(index)
    idx_total = sum(len(i) for i in levels) * 16
    out = bytearray(b'PMAP') + struct.pack('<BBHI', 1, len(LEVELS), 0, int(time.time()))
    b = tiles.bbox
    out += struct.pack('<iiii', *(round(v * 1e6) for v in b)) + name.encode()[:15].ljust(16, b'\0')
    off = head_len
    for level, index in enumerate(levels):
        dlat, dlon = LEVELS[level]
        out += struct.pack('<iiII', round(dlat * 1e6), round(dlon * 1e6), off, len(index))
        off += len(index) * 16
    data0 = head_len + idx_total
    for index in levels:
        for (r, c), o, n in index:
            out += struct.pack('<iiII', r, c, data0 + o, n)
    assert len(out) == data0
    with open(path, 'wb') as f:
        f.write(out); f.write(body)
    return [len(i) for i in levels], len(out) + len(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('pbf'); ap.add_argument('out'); ap.add_argument('--name', default='Sachsen')
    a = ap.parse_args()
    t0 = time.time(); tiles = Tiles()
    H(tiles).apply_file(a.pbf, locations=True, idx='flex_mem')
    counts, size = write(tiles, a.out, a.name)
    print('tiles per level', counts, 'bytes', size, 'bbox', [round(v, 3) for v in tiles.bbox], 'secs %.0f' % (time.time() - t0))


if __name__ == '__main__':
    main()
