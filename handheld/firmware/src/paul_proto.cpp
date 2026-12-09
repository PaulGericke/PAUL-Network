#include <Arduino.h>
#include "paul_proto.h"
#include <string.h>
#include <math.h>

namespace pp {

static void be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

size_t buildPm1Intro(const Identity &me, const uint8_t dest[8], const uint8_t msgId[8], uint32_t ts, uint8_t *out) {
  // "PM1" | kind | pub(32) | dest(8) | id(8) | ts(4) | len(1) | body | sig(64)
  size_t o = 0;
  memcpy(out, "PM1", 3); o = 3;
  out[o++] = 2;                         // ACK-Art, leerer Body -> Gateway lernt nur den Schlüssel
  memcpy(out + o, me.pub, 32); o += 32;
  memcpy(out + o, dest, 8); o += 8;
  memcpy(out + o, msgId, 8); o += 8;
  be32(out + o, ts); o += 4;
  out[o++] = 0;
  pc::sign(me, out, o, out + o);
  return o + 64;                        // 121
}

size_t buildPm3(const Identity &me, const uint8_t peerPub[32], const uint8_t msgId[8], uint32_t ts,
                const uint8_t *body, size_t len, bool ack, uint8_t *out) {
  if (len > 120 || (ack && len)) return 0;
  uint8_t dest[8]; pc::nodeId(peerPub, dest);
  memcpy(out, "PM3", 3);
  out[3] = ack ? 2 : 1;
  memcpy(out + 4, me.id, 8);
  memcpy(out + 12, dest, 8);
  memcpy(out + 20, msgId, 8);
  be32(out + 28, ts);
  uint8_t key[32], h[32];
  if (!pc::pairKey(me, peerPub, key)) return 0;
  pc::sha256(out, PM3_HEADER, h);
  pc::aeadEncrypt(key, h, out, PM3_HEADER, body, len, out + PM3_HEADER);
  memset(key, 0, 32);
  return PM3_OVERHEAD + len;
}

Pm3Status parsePm3(const Identity &me, const uint8_t *raw, size_t len, KeyLookup lookup, Pm3Result &r) {
  if (len < 3 || memcmp(raw, "PM3", 3) != 0) return PM3_NOT_PM3;
  if (len < PM3_OVERHEAD || len > PM3_OVERHEAD + 120) return PM3_BAD;
  r.kind = raw[3];
  if (r.kind != 1 && r.kind != 2) return PM3_BAD;
  if (r.kind == 2 && len != PM3_OVERHEAD) return PM3_BAD;
  if (memcmp(raw + 12, me.id, 8) != 0) return PM3_NOT_FOR_ME;
  memcpy(r.sender, raw + 4, 8);
  memcpy(r.msgId, raw + 20, 8);
  r.timestamp = rd32(raw + 28);
  uint8_t pub[32];
  if (!lookup(r.sender, pub)) return PM3_UNKNOWN_SENDER;
  uint8_t key[32], h[32];
  if (!pc::pairKey(me, pub, key)) return PM3_AUTH_FAIL;
  pc::sha256(raw, PM3_HEADER, h);
  size_t n = len - PM3_OVERHEAD;
  uint8_t pt[121];
  bool ok = pc::aeadDecrypt(key, h, raw, PM3_HEADER, raw + PM3_HEADER, len - PM3_HEADER, pt);
  memset(key, 0, 32);
  if (!ok) return PM3_AUTH_FAIL;
  memcpy(r.text, pt, n); r.text[n] = 0;
  return PM3_OK;
}

size_t buildMapper(const Identity &me, uint32_t seq, uint32_t ts, double lat, double lon, int alt,
                   float hdop, uint8_t sats, int8_t power, bool valid, uint8_t *out, bool wantReply) {
  out[0] = 0xE1; out[1] = 'P'; out[2] = 'M'; out[3] = 1;
  memcpy(out + 4, me.id, 8);
  be32(out + 12, seq);
  be32(out + 16, ts);
  be32(out + 20, (uint32_t)(int32_t)lround(valid ? lat * 1e7 : 0));
  be32(out + 24, (uint32_t)(int32_t)lround(valid ? lon * 1e7 : 0));
  int16_t a = valid ? (int16_t)constrain(alt, -32768, 32767) : 0;
  out[28] = (uint16_t)a >> 8; out[29] = (uint16_t)a & 0xFF;
  out[30] = (hdop <= 0 || hdop > 25.4f) ? 255 : (uint8_t)lroundf(hdop * 10);
  out[31] = sats;
  out[32] = (uint8_t)power;
  out[33] = (valid ? 1 : 0) | (wantReply ? 0 : 2);
  pc::sign(me, out, 34, out + 34);
  return PMP_SIZE;
}

bool parsePma(const Identity &me, const uint8_t *raw, size_t len, PmaResult &r) {
  if (len != PMA_SIZE || raw[0] != 0xE1 || raw[1] != 'P' || raw[2] != 'A' || raw[3] != 1) return false;
  if (memcmp(raw + 12, me.id, 8) != 0) return false;
  memcpy(r.node, raw + 4, 8);
  r.seq = rd32(raw + 20);
  r.rssi = (int16_t)((uint16_t)raw[24] << 8 | raw[25]);
  r.snr = (int8_t)raw[26] / 4.0f;
  return true;
}

bool parseBeacon(const uint8_t *raw, size_t len, uint8_t pub[32], uint32_t &ts) {
  if (len != ON5_SIZE || memcmp(raw, "ON5", 3) != 0) return false;
  if (!pc::verify(raw + 3, raw, ON5_SIZE - 64, raw + ON5_SIZE - 64)) return false;
  memcpy(pub, raw + 3, 32);
  // Zeitstempel = u64 an Offset 47, untere 32 Bit reichen bis 2106
  ts = rd32(raw + 51);
  return true;
}

// wie messenger.lora_airtime (CR 4/5, CRC an, expliziter Header, Präambel 8)
float airtime(size_t n, int sf, float bwKHz) {
  float bw = bwKHz * 1000.0f;
  int de = (sf >= 11 && bwKHz == 125.0f) ? 1 : 0;
  float sym = powf(2, sf) / bw;
  float pre = (8 + 4.25f) * sym;
  int num = 8 * (int)n - 4 * sf + 28 + 16;
  int den = 4 * (sf - 2 * de);
  int ps = 8 + max((int)ceilf((float)num / den) * 5, 0);
  return pre + ps * sym;
}

}  // namespace pp
