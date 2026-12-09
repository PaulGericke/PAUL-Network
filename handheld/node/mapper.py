import base64, hashlib, json, secrets, struct

MAGIC = b"\xe1PM"
VERSION = 1
BODY_SIZE = 34
FRAME_SIZE = BODY_SIZE + 64
SCHEMA = "paulnet-mapper-rx-v1"


FLAG_NO_REPLY = 0x02   # PAUL_MAPPER_V6: flags bit 1 = handheld does not listen for a reply to this frame


def is_frame(raw):
    return len(raw) >= 4 and raw[:3] == MAGIC


def parse(raw):
    if len(raw) != FRAME_SIZE or raw[:3] != MAGIC:
        raise ValueError("invalid mapper frame")
    if raw[3] != VERSION:
        raise ValueError("unknown mapper frame version")
    seq, ts, lat, lon, alt, hdop, sats, power, flags = struct.unpack(">IIiihBBbB", raw[12:BODY_SIZE])
    return {"sender": raw[4:12].hex(), "sequence": seq, "timestamp": ts, "valid": bool(flags & 1),
            "reply_wanted": not (flags & FLAG_NO_REPLY),   # PAUL_MAPPER_V6
            "latitude": lat / 10_000_000, "longitude": lon / 10_000_000, "altitude_m": alt,
            "hdop": None if hdop == 255 else hdop / 10, "satellites": sats, "tx_power": power}


def verify(raw, public_raw):
    """Collector: Mapper-ID und Ed25519-Signatur des Handhelds prüfen."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    info = parse(raw)
    if hashlib.sha256(public_raw).digest()[:8].hex() != info["sender"]:
        raise ValueError("public key does not match mapper ID")
    Ed25519PublicKey.from_public_bytes(public_raw).verify(raw[BODY_SIZE:], raw[:BODY_SIZE])
    return info


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def signed_observation(private, public_raw, node_id, gateway_eui, node_version, raw, packet, now):
    """Node: empfangenen PMP-Frame in einen node-signierten Report verpacken."""
    if is_sensor_query(raw):   # PAUL_MAPPER_V7
        handle_sensor_query(raw, packet, node_id)
        raise ValueError("sensor_query")
    info = parse(raw)
    body = {
        "schema": SCHEMA, "kind": "mapper_rx", "version": node_version, "node": node_id,
        "gateway": gateway_eui, "public_key": base64.b64encode(public_raw).decode(),
        "timestamp": int(now), "nonce": secrets.token_hex(16), "mapper": info["sender"],
        "sequence": info["sequence"], "frame": base64.b64encode(raw).decode(),
        "frequency": float(packet["freq"]), "datr": str(packet["datr"]),
        "rssi": float(packet["rssi"]), "snr": float(packet["lsnr"]),
    }
    body["signature"] = base64.b64encode(private.sign(canonical_bytes(body))).decode()
    return body


# --------------------------------------------------------------------------
# PMA v1 - "heard by" reply (mapper v2)
#
# A node that heard a PMP frame answers with a tiny unsigned frame so the
# handheld can show live which gateways heard it (and at what RSSI/SNR).
# The authoritative, signed record stays the /v1/mapper report.
#
#   0  E1 'P' 'A'      magic
#   3  version (1)
#   4  node ID (8)     replying PAUL node
#   12 mapper ID (8)   addressee
#   20 sequence u32    PMP sequence that was heard
#   24 rssi     i16    dBm (uplink as heard by the node)
#   26 snr      i8     quarter dB
#   = 27 bytes
#
# Collision avoidance (PAUL_MAPPER_V4): replies go into one of ACK_SLOTS slots
# after the uplink.  Slot width = airtime of the 27-byte reply at the uplink's
# SF + ACK_GUARD (SF7 0.37 s ... SF12 1.95 s), first slot ACK_FIRST s after the
# uplink.  The slot index = hash(node ID, sequence) % ACK_SLOTS, so two nodes
# that collide on one frame land in different slots on the next one.  At most
# once per MAPPER_ACK_INTERVAL per mapper; a reply that misses the start of
# its slot by more than ACK_LATE is dropped (it would hit the next slot).
# Handheld listen window after the END of its frame:
#   ACK_FIRST + ACK_SLOTS * slot_width  (+ 0.5 s margin) -> see listen_window().
# --------------------------------------------------------------------------
import os
import time as _time

ACK_MAGIC = b"\xe1PA"
ACK_SIZE = 27
ACK_INTERVAL = float(os.environ.get("MAPPER_ACK_INTERVAL", "60"))   # 0 = never answer
ACK_SLOTS = 8
ACK_FIRST = 2.0   # PAUL_MAPPER_V4: s after the uplink before the first slot (handheld TX->RX switch)
ACK_GUARD = 0.3   # PAUL_MAPPER_V4: gap between slots (node loop + gateway latency)
ACK_LATE = 0.28   # PAUL_MAPPER_V5.2 marker. PAUL_MAPPER_V5.1 marker. PAUL_MAPPER_V4.1: max lateness (node loop ticks every 0.25 s), reply still ends before next slot
# PAUL_MAPPER_V3: replies go out on their own channel (Cardputer fw >= 0.3.0 listens on 867.3 MHz,
# same SF, IQ normal, ~13 s + 2x airtime after each frame). "0" = old behaviour (normal TX channel).
ACK_FREQUENCY = float(os.environ.get("MAPPER_ACK_FREQUENCY", "867.3") or 0) or None
# Lock-out after each reply proportional to its airtime: at most MAPPER_ACK_BUDGET s/h for replies.
ACK_BUDGET = float(os.environ.get("MAPPER_ACK_BUDGET", "10"))


def _sf_bw(datr):
    d = str(datr).upper()
    return int(d.split("SF")[1].split("BW")[0]), int(d.split("BW")[1]) * 1000


def airtime(payload_len, datr, preamble=8):
    """LoRa airtime in s, CR 4/5, CRC on, explicit header (same formula as messenger.lora_airtime)."""
    import math
    sf, bw = _sf_bw(datr)
    de = 1 if sf >= 11 and bw == 125000 else 0
    symbol = (2 ** sf) / bw
    numerator = 8 * int(payload_len) - 4 * sf + 28 + 16
    payload_symbols = 8 + max(math.ceil(numerator / (4 * (sf - 2 * de))) * 5, 0)
    return (preamble + 4.25) * symbol + payload_symbols * symbol


def slot_width(datr):
    return airtime(ACK_SIZE, datr) + ACK_GUARD


def listen_window(datr):
    """Seconds the handheld must listen after the end of its frame (all slots + 0.5 s)."""
    return ACK_FIRST + ACK_SLOTS * slot_width(datr) + 0.5


def slot_index(node_id, sequence):
    return int(hashlib.sha256(bytes.fromhex(node_id) + struct.pack(">I", int(sequence) & 0xFFFFFFFF))
               .hexdigest()[:4], 16) % ACK_SLOTS


def _log(event, **fields):
    """PAUL_MAPPER_V4.1: one JSON line on stdout like the node's own events (never raises)."""
    try:
        import datetime
        print(json.dumps(dict({"type": event, "time": datetime.datetime.now(datetime.timezone.utc).isoformat()},
                              **fields)), flush=True)
    except Exception:
        pass


def make_ack_frame(node_id, mapper_id, sequence, rssi, snr):
    return (ACK_MAGIC + bytes([1]) + bytes.fromhex(node_id) + bytes.fromhex(mapper_id)
            + struct.pack(">Ihb", int(sequence) & 0xFFFFFFFF,
                          max(-32768, min(32767, int(round(float(rssi))))),
                          max(-128, min(127, int(round(float(snr) * 4))))))


def parse_ack_frame(raw):
    if len(raw) != ACK_SIZE or raw[:3] != ACK_MAGIC or raw[3] != 1:
        raise ValueError("invalid mapper ack")
    seq, rssi, snr4 = struct.unpack(">Ihb", raw[20:27])
    return {"node": raw[4:12].hex(), "mapper": raw[12:20].hex(), "sequence": seq,
            "rssi": rssi, "snr": snr4 / 4}


def _drop_reason(handed, at, now):
    """PAUL_MAPPER_V5.1: why a planned reply was not sent in its slot.
    radio_gate = node asked, duty cycle / airtime reserve not ready; rx_guard = LoRaWAN RX1/RX2 window
    of a just-heard uplink covered the slot; too_late = node loop was busy (other TX) or too slow."""
    if handed:
        return "radio_gate"
    try:
        import sys
        guard = sys.modules["mesh"]._RX_GUARD["until"]
        if guard > _time.monotonic() - (now - at):
            return "rx_guard"
    except Exception:
        pass
    return "too_late"


INTERVAL_SLACK = 5.0   # PAUL_MAPPER_V5.2

# PAUL_MAPPER_V6: remember which IDs are handhelds (they sent us a mapper frame). The messenger then
# keeps SF7 for all attempts to them: a handheld (single SX1262) only listens on SF7, so the SF8/SF9
# retries for gateways never reached it. Kept 30 days in <DATA_DIR>/mapper-handhelds.json.
HANDHELD_FILE = os.path.join(os.environ.get("DATA_DIR", "/data"), "mapper-handhelds.json")
HANDHELD_TTL = 30 * 86400.0
HANDHELD_SAVE_EVERY = 600.0
_handhelds = None
_handhelds_saved = [0.0]


def _handheld_map():
    global _handhelds
    if _handhelds is None:
        _handhelds = {}
        try:
            with open(HANDHELD_FILE) as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                _handhelds = {str(k).lower(): float(v) for k, v in raw.items()
                              if isinstance(v, (int, float)) and len(str(k)) == 16}
        except (OSError, ValueError, TypeError):
            pass
    return _handhelds


def note_handheld(mapper_id, now=None):
    """Never raises: a storage problem must not cost the mapper reply."""
    try:
        now = _time.time() if now is None else float(now)
        known = _handheld_map()
        key = str(mapper_id).lower()
        new = key not in known
        known[key] = now
        if new or now - _handhelds_saved[0] >= HANDHELD_SAVE_EVERY:
            for k in [k for k, t in known.items() if now - t > HANDHELD_TTL]:
                del known[k]
            tmp = HANDHELD_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(known, f)
            os.replace(tmp, HANDHELD_FILE)
            _handhelds_saved[0] = now
            if new:
                _log("MAPPER_HANDHELD_KNOWN", mapper=key)
    except Exception:
        pass


def is_handheld(peer, now=None):
    try:
        now = _time.time() if now is None else float(now)
        t = _handheld_map().get(str(peer).lower())
        return t is not None and now - t <= HANDHELD_TTL
    except Exception:
        return False


class AckQueue:
    """Pending 'heard by' replies of this node (in memory, tiny)."""

    def __init__(self, node_id, interval=None, clock=_time.time):
        self.node_id = node_id
        self.interval = ACK_INTERVAL if interval is None else float(interval)
        self.slot = ACK_FIRST   # PAUL_MAPPER_V4: delay of the last offered reply (was fixed per node)
        self.clock = clock
        self.last = {}       # mapper -> last reply time
        self.pending = {}    # mapper -> (due, frame, datr)
        self.blocked_until = 0.0   # kept for compatibility (V3 lock-out, no longer used)
        self.spent = []            # PAUL_MAPPER_V5: (time, airtime) of replies in the last hour
        self.offered = {}          # PAUL_MAPPER_V4.1: mapper -> times due() handed the reply to the node
        self.last_due_call = 0.0   # PAUL_MAPPER_V4.1: when the node loop last asked
        self.rx_at = {}            # PAUL_MAPPER_V5.2: mapper -> RX time of the pending frame
        _ACKQ[0] = self            # PAUL_MAPPER_V7: sensor replies use this queue

    def offer(self, raw, packet, now=None):
        try:
            note_handheld(parse(raw)["sender"], now)   # PAUL_MAPPER_V6
        except (ValueError, struct.error):
            pass
        if self.interval <= 0:
            return False   # receive-only node (MAPPER_ACK_INTERVAL 0): no reply, nothing to log
        now = self.clock() if now is None else now
        info = parse(raw)
        mapper = info["sender"]
        seq = info.get("sequence")
        if not info.get("reply_wanted", True):   # PAUL_MAPPER_V6: handheld asks only every n-th frame
            _log("MAPPER_ACK_SKIP", mapper=mapper, sequence=seq, reason="not_requested")
            return False
        if mapper in self.pending:   # PAUL_MAPPER_V5.1: every "no reply" gets a reason
            _log("MAPPER_ACK_SKIP", mapper=mapper, sequence=seq, reason="pending")
            return False
        # PAUL_MAPPER_V5.2: interval counted from the RX of the last answered frame (was: our TX,
        # 2-7 s later -> a mapper keeping exactly 60 s got every 2nd frame skipped), 5 s slack for jitter.
        wait = self.interval - INTERVAL_SLACK - (now - self.last.get(mapper, -1e9))
        if wait > 0:
            _log("MAPPER_ACK_SKIP", mapper=mapper, sequence=seq, reason="interval", wait_s=round(wait, 1))
            return False
        datr = str(packet["datr"])
        try:   # PAUL_MAPPER_V4: airtime-wide slots, index varies per frame
            delay = ACK_FIRST + slot_index(self.node_id, info["sequence"]) * slot_width(datr)
        except (IndexError, ValueError):
            _log("MAPPER_ACK_SKIP", mapper=mapper, sequence=seq, reason="bad_datr", datr=datr)
            return False
        need = airtime(ACK_SIZE, datr)
        if not self.budget_left(now + delay, need):   # PAUL_MAPPER_V5: hourly budget
            _log("MAPPER_ACK_SKIP", mapper=mapper, sequence=seq, reason="budget",
                 spent_s=round(sum(a for _, a in self.spent), 2), need_s=round(need, 2), budget_s=ACK_BUDGET)
            return False
        self.slot = delay
        frame = make_ack_frame(self.node_id, mapper, info["sequence"], packet["rssi"], packet["lsnr"])
        self.pending[mapper] = (now + delay, frame, datr)
        self.rx_at[mapper] = now   # PAUL_MAPPER_V5.2
        return True

    def due(self, now=None):
        """Return (mapper, frame, datr) whose slot has come, dropping stale ones."""
        now = self.clock() if now is None else now
        gap, self.last_due_call = now - self.last_due_call, now
        for mapper, (at, frame, datr) in sorted(self.pending.items(), key=lambda kv: kv[1][0]):
            if now > at + (SENSOR_LATE if str(mapper).startswith("s:") else ACK_LATE):   # PAUL_MAPPER_V4 / V7
                del self.pending[mapper]
                self.rx_at.pop(mapper, None)
                handed = self.offered.pop(mapper, 0)
                # handed > 0: node got it but radio gate / duty cycle was not ready;
                # handed == 0: node loop did not ask in time (RX guard or a slow loop pass, see loop_gap_s)
                _log("MAPPER_ACK_DROPPED", mapper=mapper, reason=_drop_reason(handed, at, now),
                     late_s=round(now - at, 2), handed=handed, loop_gap_s=round(gap, 2))
                continue
            if now >= at:
                self.offered[mapper] = self.offered.get(mapper, 0) + 1
                return mapper, frame, datr
        return None

    def sent(self, mapper, now=None, airtime=0.0):
        now = self.clock() if now is None else now
        at = self.pending.pop(mapper, (now,))[0]
        self.offered.pop(mapper, None)
        _log("MAPPER_ACK_SLOT", mapper=mapper, late_s=round(now - at, 2), delay_s=round(self.slot, 2))
        self.last[mapper] = self.rx_at.pop(mapper, now)   # PAUL_MAPPER_V5.2: RX time of the answered frame
        if airtime:   # PAUL_MAPPER_V5: sliding 1 h budget instead of a lock-out after every reply
            self.spent.append((now, float(airtime)))

    def budget_left(self, at, need):
        """PAUL_MAPPER_V5: True if a reply of `need` s at time `at` keeps the last hour within ACK_BUDGET.
        No pause after each reply: e.g. 10 s/h = 6 SF12 or ~24 SF10 replies per hour, back to back."""
        self.spent = [(t, a) for t, a in self.spent if at - t < 3600.0]
        if ACK_BUDGET <= 0:
            return True
        return sum(a for _, a in self.spent) + need <= ACK_BUDGET

    def drop(self, mapper):
        if self.pending.pop(mapper, None) is not None:
            _log("MAPPER_ACK_DROPPED", mapper=mapper, reason="radio_gate")
        self.offered.pop(mapper, None)
        self.rx_at.pop(mapper, None)


# --------------------------------------------------------------------------
# PAUL_MAPPER_V7: sensor values for a handheld over LoRa
#
# The handheld sends a signed query (80 B: E1 'P' 'M' 02 | mapper 8 | ts u32 | sig 64). A replying node
# (MAPPER_ACK_INTERVAL > 0) hands it to the server (POST /v1/mapper-sensors), which checks the signature and
# that the handheld is linked to an account, and returns the values encrypted for that handheld. Only the first
# relaying node gets an answer (server dedupe), so replies do not collide. The node sends
#   E1 'P' 'R' 01 | node 8 | mapper 8 | ts 4 | blob   on the reply channel at the query's SF,
# through the same queue, radio gate and hourly airtime budget as the "heard by" replies.
# --------------------------------------------------------------------------
SENSOR_Q_SIZE = 80
SENSOR_R_MAGIC = b"\xe1PR"
SENSOR_MIN_GAP = 15.0     # s between relayed queries per handheld
SENSOR_LATE = 4.0         # a sensor reply may wait this long for the radio (only one node answers)
_ACKQ = [None]
_sensor_last = {}


def is_sensor_query(raw):
    return len(raw) == SENSOR_Q_SIZE and raw[:3] == MAGIC and raw[3] == 2


def _collector_url():
    import sys
    url = getattr(sys.modules.get("__main__"), "COLLECTOR_URL", "") or os.environ.get("COLLECTOR_URL", "")
    if not str(url).startswith("https://"):
        url = "https://node.paulnetwork.io"
    return str(url).rstrip("/")


def _sensor_relay(raw, datr, node_id, mapper, rx_at):
    import threading
    import urllib.request

    def work():
        try:
            body = json.dumps({"frame": base64.b64encode(raw).decode(), "node": node_id}).encode()
            req = urllib.request.Request(_collector_url() + "/v1/mapper-sensors", data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                answer = json.load(resp)
        except Exception as error:
            _log("MAPPER_SENSOR_DROPPED", mapper=mapper, reason="server", error=str(error)[:80])
            return
        if not answer.get("ok"):
            _log("MAPPER_SENSOR_DROPPED", mapper=mapper, reason=str(answer.get("error"))[:40])
            return
        try:
            blob = base64.b64decode(answer["blob"])
        except (KeyError, ValueError, TypeError):
            _log("MAPPER_SENSOR_DROPPED", mapper=mapper, reason="bad_blob")
            return
        frame = SENSOR_R_MAGIC + bytes([1]) + bytes.fromhex(node_id) + bytes.fromhex(mapper) + raw[12:16] + blob
        q = _ACKQ[0]
        now = _time.time()
        need = airtime(len(frame), datr)
        if q is None or not q.budget_left(now, need):
            _log("MAPPER_SENSOR_DROPPED", mapper=mapper, reason="budget", need_s=round(need, 2))
            return
        q.pending["s:" + mapper] = (max(now, rx_at + ACK_FIRST), frame, datr)
        _log("MAPPER_SENSOR_QUEUED", mapper=mapper, sensors=answer.get("sensors"), bytes=len(frame),
             fetch_s=round(now - rx_at, 2))

    threading.Thread(target=work, daemon=True).start()


def handle_sensor_query(raw, packet, node_id):
    """Never raises. Receive-only nodes ignore queries."""
    try:
        q = _ACKQ[0]
        mapper = raw[4:12].hex()
        if q is None or q.interval <= 0:
            _log("MAPPER_SENSOR_SKIP", mapper=mapper, reason="receive_only")
            return
        now = _time.time()
        if now - _sensor_last.get(mapper, 0.0) < SENSOR_MIN_GAP:
            _log("MAPPER_SENSOR_SKIP", mapper=mapper, reason="gap")
            return
        _sensor_last[mapper] = now
        note_handheld(mapper, now)
        _log("MAPPER_SENSOR_QUERY", mapper=mapper, rssi=packet.get("rssi"), snr=packet.get("lsnr"),
             datr=packet.get("datr"))
        _sensor_relay(bytes(raw), str(packet["datr"]), node_id, mapper, now)
    except Exception as error:
        _log("MAPPER_SENSOR_DROPPED", reason="error", error=str(error)[:80])
