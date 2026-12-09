#!/usr/bin/env python3
"""PAUL_HANDHELD_MAPS_V2: sign all basemaps in /var/www/paulnetwork/handheld/maps and write maps.json.
Signed per map (Ed25519, same release key as the firmware): "paul-handheld-map-v1|<file>|<size>|<sha256hex>".
Run as root:  python3 map-release.py [--name sachsen.pmap=Sachsen ...]"""
import base64, hashlib, json, re, struct, sys, time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
KEY = Path('/root/paul-release-key/handheld_ed25519.pem')
DIR = Path('/var/www/paulnetwork/handheld/maps')
URL = 'https://paulnetwork.io/handheld/maps/'
key = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
# Anzeigenamen (kurz genug für die Setup-Zeile des Handhelds, ~12 Zeichen)
NAMES = {'baden-wuerttemberg': 'Baden-Württ.', 'bayern': 'Bayern', 'berlin': 'Berlin', 'brandenburg': 'Brandenburg',
         'bremen': 'Bremen', 'hamburg': 'Hamburg', 'hessen': 'Hessen', 'mecklenburg-vorpommern': 'Meckl.-Vorp.',
         'niedersachsen': 'Niedersachsen', 'nordrhein-westfalen': 'NRW', 'rheinland-pfalz': 'Rheinl.-Pfalz',
         'saarland': 'Saarland', 'sachsen': 'Sachsen', 'sachsen-anhalt': 'Sachs.-Anhalt',
         'schleswig-holstein': 'Schlesw.-Holst.', 'thueringen': 'Thüringen'}
maps = []
for f in sorted(DIR.glob('*.pmap')):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,26}\.pmap', f.name):
        print('skip (name)', f.name); continue
    data = f.read_bytes()
    if data[:4] != b'PMAP':
        print('skip (no PMAP)', f.name); continue
    name = NAMES.get(f.stem) or data[28:44].split(b'\0')[0].decode('utf-8', 'replace') or f.stem
    created = struct.unpack_from('<I', data, 8)[0]
    sha = hashlib.sha256(data).hexdigest()
    msg = f'paul-handheld-map-v1|{f.name}|{len(data)}|{sha}'.encode()
    sig = base64.b64encode(key.sign(msg)).decode()
    maps.append({'name': name, 'file': f.name, 'url': URL + f.name, 'size': len(data), 'sha256': sha,
                 'created': created, 'sig': sig})
out = {'generated': int(time.time()), 'source': 'OpenStreetMap contributors, ODbL', 'maps': maps}
tmp = DIR / 'maps.json.new'
tmp.write_text(json.dumps(out, indent=1) + '\n'); tmp.chmod(0o644); tmp.replace(DIR / 'maps.json')
print(json.dumps([[m['file'], m['size'], m['sha256'][:16]] for m in maps]))
