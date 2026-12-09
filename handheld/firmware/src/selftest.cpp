// Boot-Selbsttest: reproduziert Frames, die mit dem echten Gateway-Code
// (messenger.py / protocol.py / mapper.py) erzeugt wurden – Byte für Byte.
#include <Arduino.h>
#include <string.h>
#include "paul_proto.h"
#include "test_vectors.h"

static bool tvLookup(const uint8_t id[8], uint8_t pub[32]) {
  uint8_t want[8]; pc::nodeId(TV_PUB_B, want);
  if (memcmp(id, want, 8) != 0) return false;
  memcpy(pub, TV_PUB_B, 32);
  return true;
}

static bool check(const char *name, bool ok, String &log) {
  log += String(ok ? "OK   " : "FAIL ") + name + "\n";
  return ok;
}

bool runSelfTest(String &log) {
  bool all = true;
  Identity a;
  pc::identityFromSeed(TV_SEED_A, a);
  all &= check("ed25519 pub", memcmp(a.pub, TV_PUB_A, 32) == 0, log);
  all &= check("node id", strcmp(a.idHex, TV_ID_A) == 0, log);

  uint8_t key[32];
  bool pk = pc::pairKey(a, TV_PUB_B, key);
  all &= check("pair key", pk && memcmp(key, TV_PAIR, 32) == 0, log);

  uint8_t mid[8]; pc::fromHex(TV_MSG_ID, mid, 8);
  uint8_t buf[200];
  size_t n = pp::buildPm3(a, TV_PUB_B, mid, TV_TS, (const uint8_t *)TV_TEXT, strlen(TV_TEXT), false, buf);
  all &= check("PM3 encrypt", n == sizeof(TV_PM3) && memcmp(buf, TV_PM3, n) == 0, log);

  Pm3Result r;
  all &= check("PM3 ack decrypt", pp::parsePm3(a, TV_ACK, sizeof(TV_ACK), tvLookup, r) == PM3_OK && r.kind == 2, log);
  bool rep = pp::parsePm3(a, TV_REPLY, sizeof(TV_REPLY), tvLookup, r) == PM3_OK;
  all &= check("PM3 reply decrypt", rep && strcmp(r.text, "Antwort vom Gateway") == 0, log);

  uint8_t destB[8]; pc::nodeId(TV_PUB_B, destB);
  n = pp::buildPm1Intro(a, destB, mid, TV_TS, buf);
  all &= check("PM1 intro", n == sizeof(TV_PM1) && memcmp(buf, TV_PM1, n) == 0, log);

  n = pp::buildMapper(a, 7, TV_TS, 51.34, 12.37, 118, 0.9f, 11, 12, true, buf);
  all &= check("PMP mapper", n == sizeof(TV_PMP) && memcmp(buf, TV_PMP, n) == 0, log);
  n = pp::buildMapper(a, 7, TV_TS, 51.34, 12.37, 118, 0.9f, 11, 12, true, buf, false);   // Mapper V6
  all &= check("PMP no-reply flag", n == sizeof(TV_PMP) && memcmp(buf, TV_PMP, 33) == 0 && buf[33] == 3, log);

  uint8_t pub[32]; uint32_t ts = 0;
  bool b = pp::parseBeacon(TV_BEACON, sizeof(TV_BEACON), pub, ts);
  all &= check("ON5 beacon", b && memcmp(pub, TV_PUB_B, 32) == 0 && ts == TV_TS, log);
  PmaResult pr;
  bool pa = pp::parsePma(a, TV_PMA, sizeof(TV_PMA), pr);
  all &= check("PMA heard-by", pa && memcmp(pr.node, destB, 8) == 0 && pr.seq == 7 && pr.rssi == -98 && pr.snr == 4.5f, log);
  return all;
}
