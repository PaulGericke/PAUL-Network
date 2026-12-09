#pragma once
#include "paul_crypto.h"

// Frameformate – byte-identisch zu den Gateways:
//   PM1  (messenger.make_frame)          121+n  nur als Schlüssel-Vorstellung (ACK-Art, leer)
//   PM3  (messenger.make_secure_frame)   48+n   verschlüsselte Nachricht / ACK
//   ON5  (protocol.make_beacon)          142    Gateway-Beacon -> lernt Gateway-Schlüssel
//   PMP  (gateway/node/mapper.py)        98     Mapper-Position, signiert

#define PM1_SIZE 121
#define PM3_HEADER 32
#define PM3_OVERHEAD 48
#define ON5_SIZE 142
#define PMP_SIZE 98
#define PMA_SIZE 27

struct PmaResult {
  uint8_t node[8];
  uint32_t seq;
  int16_t rssi;
  float snr;
};

struct Pm3Result {
  uint8_t kind;          // 1 = Nachricht, 2 = ACK
  uint8_t sender[8];
  uint8_t msgId[8];
  uint32_t timestamp;
  char text[121];
};

enum Pm3Status { PM3_NOT_PM3, PM3_NOT_FOR_ME, PM3_BAD, PM3_UNKNOWN_SENDER, PM3_AUTH_FAIL, PM3_OK };

// Callback: Public Key zum 8-Byte-Sender holen
typedef bool (*KeyLookup)(const uint8_t id[8], uint8_t pub[32]);

namespace pp {
size_t buildPm1Intro(const Identity &me, const uint8_t dest[8], const uint8_t msgId[8], uint32_t ts, uint8_t *out);
size_t buildPm3(const Identity &me, const uint8_t peerPub[32], const uint8_t msgId[8], uint32_t ts,
                const uint8_t *body, size_t len, bool ack, uint8_t *out);
Pm3Status parsePm3(const Identity &me, const uint8_t *raw, size_t len, KeyLookup lookup, Pm3Result &r);
size_t buildMapper(const Identity &me, uint32_t seq, uint32_t ts, double lat, double lon, int alt,
                   float hdop, uint8_t sats, int8_t power, bool valid, uint8_t *out,
                   bool wantReply = true);   // false = flags bit1: Nodes antworten nicht (Mapper V6)
// PMA "gehoert von"-Antwort eines Nodes; true nur wenn an mich adressiert
bool parsePma(const Identity &me, const uint8_t *raw, size_t len, PmaResult &r);
bool parseBeacon(const uint8_t *raw, size_t len, uint8_t pub[32], uint32_t &ts);
float airtime(size_t payloadLen, int sf, float bwKHz = 125.0f);
}  // namespace pp
