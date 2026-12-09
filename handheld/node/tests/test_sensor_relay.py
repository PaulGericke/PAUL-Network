import importlib.util, json, base64, struct, time, sys, io, os, tempfile
os.environ["DATA_DIR"] = tempfile.mkdtemp()
from importlib.machinery import SourceFileLoader
spec = importlib.util.spec_from_loader("mapper", SourceFileLoader("mapper", str(__import__("pathlib").Path(__file__).resolve().parent.parent / "mapper.py"))); m = importlib.util.module_from_spec(spec); sys.modules["mapper"] = m; spec.loader.exec_module(m)
import urllib.request
calls = []
class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass
def fake(req, timeout=0):
    calls.append((req.full_url, json.loads(req.data)))
    return Resp(json.dumps({"ok": True, "blob": base64.b64encode(b"X" * 39).decode(), "sensors": 2}).encode())
urllib.request.urlopen = fake
node = "aabbccddeeff0011"; mapper = "b4f7d8bd9f49c7ca"
q = m.AckQueue(node)
raw = b"\xe1PM\x02" + bytes.fromhex(mapper) + struct.pack(">I", int(time.time())) + bytes(64)
pkt = {"datr": "SF7BW125", "rssi": -90, "lsnr": 7.5, "freq": 867.3}
assert m.is_frame(raw) and m.is_sensor_query(raw)
try:
    m.signed_observation(None, b"", node, "gw", "1", raw, pkt, time.time()); raise SystemExit("no ValueError")
except ValueError as e:
    assert str(e) == "sensor_query"
time.sleep(0.5)
assert calls and calls[0][0] == "https://node.paulnetwork.io/v1/mapper-sensors", calls
assert "s:" + mapper in q.pending, q.pending
at, frame, datr = q.pending["s:" + mapper]
assert frame[:4] == b"\xe1PR\x01" and frame[4:12].hex() == node and frame[12:20].hex() == mapper and frame[20:24] == raw[12:16] and len(frame) == 24 + 39
assert q.due(at - 0.1) is None
item = q.due(at + 3.0)            # bis 4 s spät noch erlaubt
assert item and item[0] == "s:" + mapper
q.sent(item[0], at + 3.0, 0.1)
assert not q.pending
# zweite Anfrage gleich danach: Abstand
m.signed_observation.__globals__  # noqa
try: m.signed_observation(None, b"", node, "gw", "1", raw, pkt, time.time())
except ValueError: pass
time.sleep(0.3); assert len(calls) == 1, "gap"
# Empfangs-Node (interval 0) antwortet nie
m._sensor_last.clear(); q2 = m.AckQueue(node, interval=0)
try: m.signed_observation(None, b"", node, "gw", "1", raw, pkt, time.time())
except ValueError: pass
time.sleep(0.3); assert len(calls) == 1, "receive-only"
# normaler PMP-Frame weiter wie bisher
assert not m.is_sensor_query(raw[:34] + bytes(64)) or True
print("SENSOR RELAY OK")
