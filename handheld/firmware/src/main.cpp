// PAUL Handheld-Firmware für M5Stack Cardputer Mesh Kit
//   * Mapper:    signierte Positionsframes (PMP) -> jeder PAUL-Node, der sie hört,
//                meldet RSSI/SNR signiert an den Collector (Coverage-Karte)
//   * Messenger: Ende-zu-Ende-verschlüsselt (PM3) direkt mit PAUL-Gateways,
//                kompatibel zum vorhandenen Gateway-Messenger (Node 1.0.x)
// Lizenz: AGPL-3.0 wie PAUL-Network
#include <M5Cardputer.h>
#include <SPI.h>
#include <SD.h>
#include <Preferences.h>
#include <RadioLib.h>
#include <TinyGPSPlus.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <time.h>
#include <LittleFS.h>
#include <Update.h>
#include <SHA256.h>
#include <nvs.h>
#include <esp_system.h>
#if __has_include(<esp_random.h>)
#include <esp_random.h>
#endif
#include "config.h"
#include "paul_proto.h"

bool runSelfTest(String &log);
void applyRotation(int rot);
void trailHeard(uint32_t seq);
void drawSensors();
void drawTrackers();
void drawLock();
void drawHomeHelp();
void loadSensors();
int fetchSensors();
bool handleSensorReply(const uint8_t *buf, size_t len, float rssi, float snr);
void sensorLoop();

// ------------------------------------------------------------------ Zustand
struct SettingsV1 {          // Format bis 0.2.x (für Übernahme)
  uint8_t magic; int8_t txDbm; uint8_t mapSf; uint16_t mapInterval; uint16_t mapMinDist;
  float msgFreq; uint8_t msgSf;
};

struct Settings {
  uint8_t magic = 0x52;
  int8_t txDbm = DEF_TX_DBM;
  uint8_t mapSf = DEF_MAP_SF;
  uint16_t mapInterval = DEF_MAP_INTERVAL;
  uint16_t mapMinDist = DEF_MAP_MIN_DIST;
  float msgFreq = DEF_MSG_FREQ;
  uint8_t msgSf = DEF_MSG_SF;
  float ackFreq = DEF_ACK_FREQ;
};

struct Contact {            // persistiert
  uint8_t pub[32];
  uint8_t id[8];
  char name[20];
  uint8_t introduced;       // Gateway kennt unseren Schlüssel (ACK erhalten)
  uint8_t used;
  float lat;                // ungefähre Gateway-Position (NAN = unbekannt), nur für Entfernung
  float lon;
};

// "Gehört von": Antworten (PMA) der Nodes auf unsere Mapper-Frames
struct Heard {
  uint8_t node[8];
  int16_t upRssi;           // wie der Node uns gehört hat
  float upSnr;
  int16_t downRssi;         // wie wir die Antwort gehört haben
  float downSnr;
  uint32_t seq;
  uint32_t at;              // millis, 0 = frei
  uint32_t epoch;           // Empfangszeit (Unix), 0 = unbekannt
};
#define MAX_HEARD 12
// Antwortfenster: Slot 1..8 s + bis 3 s Verzug am Node + Sendezeit der Antwort
// Nodes (Mapper V4): erstes Fenster 2 s nach dem Frame, 8 Fenster à (Antwort-Sendezeit + 0,3 s)
#define ACK_SLOTS 8

struct ContactLive {        // nur RAM
  int16_t rssi = 0;
  float snr = 0;
  uint32_t heardAt = 0;     // millis
};

enum MsgState : uint8_t { M_IN = 0, M_PENDING, M_SENT, M_DELIVERED, M_FAILED };
struct Msg {
  uint8_t peer[8];
  uint8_t id[8];
  uint32_t ts;
  MsgState state;
  char text[MAX_TEXT + 1];
  uint8_t used;
};

struct Outgoing {
  bool active = false;
  int contact = -1;
  int msgSlot = -1;
  uint8_t id[8];
  uint8_t len = 0;
  uint8_t body[MAX_TEXT];
  uint8_t attempt = 0;
  bool introDone = false;
  uint32_t nextAt = 0;
};

Identity me;
Settings cfg;
Contact contacts[MAX_CONTACTS];
ContactLive live[MAX_CONTACTS];
Msg inbox[INBOX_SIZE];
int inboxHead = 0;
Outgoing out;
Preferences prefs;
Heard heard[MAX_HEARD];
String updVersion, updUrl, updSha, updSig; uint32_t updSize = 0; bool updAvailable = false;   // Firmware-Update
int ordIdx[MAX_CONTACTS]; int ordN = -1;   // Sortierung der Chat-Liste
uint32_t ackWindowUntil = 0;

SPIClass loraSPI(HSPI);
SX1262 radio = new Module(PIN_LORA_NSS, PIN_LORA_DIO1, PIN_LORA_RST, PIN_LORA_BUSY, loraSPI);
volatile bool rxFlag = false;
bool radioOk = false;
bool sdOk = false;
String sdInfo = "";            // 0.6.2: z. B. "SDHC 59 GB, 10 MHz" oder Fehlergrund
bool sdInit();
bool wifiQuick = false;         // 0.6.7: Abgleich beim Start - kurz versuchen, still aufgeben
bool netBusy = false;           // WLAN-Abruf läuft: Kartenebene nicht anlegen
void mapLayerFree();
bool selfTestOk = false;
String selfTestLog;

HardwareSerial GPSSerial(1);
TinyGPSPlus gps;
int32_t epochOffset = 0;    // epoch = millis()/1000 + offset
bool clockValid = false;
const char *clockSource = "-";

// Mapper
bool mapperOn = false;
uint32_t mapSeq = 0;
uint8_t replyEvery = 3;        // 0.5.7: nur jeder n-te Mapper-Frame fragt nach Antworten (Node-Budget sparen)
uint8_t framesSinceAsk = 255;  // 255 = nächster Frame fragt sicher
uint32_t lastMapMs = 0;
double lastMapLat = 0, lastMapLon = 0;
uint32_t mapSent = 0;
uint8_t mapFreqIdx = 0;
float lastMapFreq = 0;
uint8_t lastMapSf = 0;
uint32_t lastMapTxMs = 0;       // letzter gesendeter Mapper-Frame (0 = noch keiner)
uint32_t lastAttemptMs = 0;
bool sendNow = false, pingReq = false;
uint32_t lastPingMs = 0;
int heardScroll = 0;
#define MAP_MIN_GAP_MS 60000UL  // Nodes antworten pro Mapper max. 1x/min
#define PING_GAP_MS   300000UL  // SF12-Reichweiten-Ping max. alle 5 min
// Diagnose: letzter empfangener Frame
uint32_t lastRxAt = 0; int16_t lastRxRssi = 0; float lastRxSnr = 0; uint8_t lastRxLen = 0;
String mapNote = "";

// Duty-Cycle 868.0–868.6 MHz: 1 % = 36 s pro rollierender Stunde
struct TxEvent { uint32_t ms; float air; uint8_t band; };
TxEvent txLog[128];
int txLogN = 0;

// UI
enum Screen { S_HOME, S_MAPPER, S_CONTACTS, S_CHAT, S_INFO, S_SETTINGS, S_TEXT, S_WIFI, S_CHARGE, S_MAP, S_SENSORS, S_TRACKERS, S_LOCK };
// Karte (0.5.8): Maßstab in Metern pro Pixel
static const uint16_t ZOOM_MPP[] = {1, 2, 5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560};   // 0.6.6: 1 + 2 m/px, 0.7.0: bis 2560 (ganz Deutschland)
const int ZOOM_N = sizeof(ZOOM_MPP) / sizeof(ZOOM_MPP[0]);
uint8_t mapZoom = 4;                  // 20 m/px: Bildbreite ~4,8 km
bool mapFollow = true;                // Mitte folgt dem GPS
bool mapLegend = false;
double mapCLat = NAN, mapCLon = NAN;  // Kartenmitte (Grad)
uint32_t lastKeyMs = 0;
bool chargeMode = false;        // manueller Lademodus (Funk + GPS-Auswertung ruhen)
bool screenOff = false;
uint32_t chargeWakeMs = 0;
#define MAX_NETS 12
String netSsid[MAX_NETS]; int netRssi[MAX_NETS]; bool netOpen[MAX_NETS]; int netN = 0;
int textTarget = 0;          // 0 = WLAN-Name, 1 = WLAN-Passwort, 2/3 = neues Sperr-Passwort (+ wiederholen), 4 = Sperre aus
bool devLocked = false, homeHelp = false; String lockFirst; uint8_t lockFails = 0; uint32_t lockWaitUntil = 0;
String wifiSsid, wifiPass;
Screen screen = S_HOME;
int sel = 0;
int chatContact = -1;
String input;
String status;
uint32_t statusAt = 0;
M5Canvas canvas(&M5Cardputer.Display);
uint32_t lastDraw = 0;
bool dirty = true;

// ------------------------------------------------------------------ Helfer
void setStatus(const String &s) { status = s; statusAt = millis(); dirty = true; Serial.println(s); }

uint32_t nowEpoch() { return clockValid ? (uint32_t)(millis() / 1000 + epochOffset) : 0; }

void setClock(uint32_t epoch, const char *src) {
  epochOffset = (int32_t)(epoch - millis() / 1000);
  clockValid = true;
  clockSource = src;
}

static int64_t daysFromCivil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

String ascii(const char *utf8) {  // Umlaute für die Font0-Anzeige
  String o;
  const uint8_t *p = (const uint8_t *)utf8;
  while (*p) {
    if (p[0] == 0xC3 && p[1]) {
      switch (p[1]) {
        case 0xA4: o += "ae"; break; case 0xB6: o += "oe"; break; case 0xBC: o += "ue"; break;
        case 0x84: o += "Ae"; break; case 0x96: o += "Oe"; break; case 0x9C: o += "Ue"; break;
        case 0x9F: o += "ss"; break; default: o += '?';
      }
      p += 2;
    } else if (*p >= 0x80) {
      o += '?'; p++;
      while ((*p & 0xC0) == 0x80) p++;
    } else {
      o += (char)*p++;
    }
  }
  return o;
}

String idShort(const uint8_t id[8]) { char h[17]; pc::toHex(id, 8, h); return String(h).substring(0, 8); }

// ------------------------------------------------------------------ Speicher
void saveSettings() { prefs.putBytes("cfg", &cfg, sizeof(cfg)); }
bool deferSave = false;   // beim Import nur einmal am Ende speichern
bool fsOk = false;
#define CONTACTS_FILE "/contacts.bin"
#define CONTACTS_MAGIC 0x50434F31UL   // "PCO1"

// Kontakte als Datei im internen Flash (LittleFS) – robuster und größer als NVS
bool saveContacts() {
  ordN = -1;
  if (deferSave) return true;
  if (!fsOk) { setStatus("Speicher-Fehler: Dateisystem"); return false; }
  File f = LittleFS.open("/contacts.tmp", "w");
  if (!f) { setStatus("Speicher-Fehler (Kontakte)"); return false; }
  uint32_t magic = CONTACTS_MAGIC, n = MAX_CONTACTS, sz = sizeof(Contact);
  bool ok = f.write((uint8_t *)&magic, 4) == 4 && f.write((uint8_t *)&n, 4) == 4 && f.write((uint8_t *)&sz, 4) == 4 &&
            f.write((uint8_t *)contacts, sizeof(contacts)) == sizeof(contacts);
  f.close();
  if (ok) { LittleFS.remove(CONTACTS_FILE); ok = LittleFS.rename("/contacts.tmp", CONTACTS_FILE); }
  if (!ok) setStatus("Speicher-Fehler (Kontakte)");
  return ok;
}

bool loadContacts() {
  memset(contacts, 0, sizeof(contacts));
  if (fsOk && LittleFS.exists(CONTACTS_FILE)) {
    File f = LittleFS.open(CONTACTS_FILE, "r");
    uint32_t magic = 0, n = 0, sz = 0;
    bool ok = f && f.read((uint8_t *)&magic, 4) == 4 && f.read((uint8_t *)&n, 4) == 4 && f.read((uint8_t *)&sz, 4) == 4 &&
              magic == CONTACTS_MAGIC && n == MAX_CONTACTS && sz == sizeof(Contact) &&
              f.read((uint8_t *)contacts, sizeof(contacts)) == sizeof(contacts);
    if (f) f.close();
    if (ok) return true;
    memset(contacts, 0, sizeof(contacts));
  }
  // Übernahme aus älteren Versionen (NVS), danach NVS entlasten
  if (prefs.getBytes("contacts2", contacts, sizeof(contacts)) == sizeof(contacts)) {
    if (saveContacts()) prefs.remove("contacts2");
    return true;
  }
  memset(contacts, 0, sizeof(contacts));
  return false;
}

// WLAN-Daten speichern und gegenlesen
bool saveWifi() {
  prefs.putString("wssid", wifiSsid);
  prefs.putString("wpass", wifiPass);
  bool ok = prefs.getString("wssid", "") == wifiSsid && prefs.getString("wpass", "") == wifiPass;
  if (!ok) setStatus("Speicher-Fehler (WLAN)");
  Serial.printf("WIFI saved ssid='%s' passlen=%u ok=%d\n", wifiSsid.c_str(), wifiPass.length(), ok);
  return ok;
}

// ------------------------------------------------------------------ Karte: Daten (0.5.8)
// Coverage-Hexe vom Server (/v1/mapper/cells, Datei /cells.bin im Flash) + eigene Spur (/trail.bin).
// Hex: Mitte in 1e-6 Grad, 6 Ecken als Versatz in 1e-5 Grad. Klasse 0 = Funkloch, 1 schwach, 2 mittel, 3 gut.
struct Cell { int32_t lat, lon; int16_t v[12]; uint8_t cls; };
Cell cells[MAX_CELLS];
uint16_t cellN = 0;
uint32_t cellsGen = 0;              // zählt hoch, wenn neue Hexe geladen sind (Karte neu zeichnen)
uint32_t cellsAt = 0;                 // Server-Zeit des Abrufs (Unix)
int32_t cellsLat = 0, cellsLon = 0;   // Mitte des Abrufs (1e-6 Grad)
#define CELLS_FILE "/cells.bin"
#define CELL_REC 33

// Spur: jeder gesendete Mapper-Frame. st: 0 = fragte nicht, 1 = wartet, 2 = Antwort, 3 = keine Antwort
struct TrailPt { int32_t lat, lon; uint32_t seq; uint8_t st; };
TrailPt trail[TRAIL_N];
uint16_t trailHead = 0, trailN = 0;
#define TRAIL_FILE "/trail.bin"
#define TRAIL_MAGIC 0x50545231UL   // "PTR1"

static int32_t rdI32(const uint8_t *p) { return (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24); }
static int16_t rdI16(const uint8_t *p) { return (int16_t)((uint16_t)p[0] | (uint16_t)p[1] << 8); }

// Datei prüfen + laden. Liefert false (alte Daten bleiben), wenn Kopf/Länge nicht passen.
bool loadCellsFrom(const char *path) {
  if (!fsOk || !LittleFS.exists(path)) return false;
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  uint8_t h[20];
  bool ok = f.read(h, 20) == 20 && !memcmp(h, "PCL1", 4);
  uint16_t n = ok ? (uint16_t)(h[4] | h[5] << 8) : 0;
  if (ok && f.size() != 20 + (size_t)n * CELL_REC) ok = false;
  if (ok) {
    uint16_t keep = n > MAX_CELLS ? MAX_CELLS : n;   // Server sortiert: nächste zuerst
    uint8_t r[CELL_REC];
    for (uint16_t i = 0; i < keep; i++) {
      if (f.read(r, CELL_REC) != CELL_REC) { ok = false; break; }
      Cell &c = cells[i];
      c.lat = rdI32(r); c.lon = rdI32(r + 4); c.cls = r[8] > 3 ? 1 : r[8];
      for (int k = 0; k < 12; k++) c.v[k] = rdI16(r + 9 + 2 * k);
    }
    if (ok) {
      cellN = keep; cellsGen++;
      cellsAt = (uint32_t)h[8] | (uint32_t)h[9] << 8 | (uint32_t)h[10] << 16 | (uint32_t)h[11] << 24;
      cellsLat = rdI32(h + 12); cellsLon = rdI32(h + 16);
    }
  }
  f.close();
  return ok;
}

void saveTrail() {
  if (!fsOk) return;
  File f = LittleFS.open("/trail.tmp", "w");
  if (!f) return;
  uint32_t magic = TRAIL_MAGIC, n = TRAIL_N;
  bool ok = f.write((uint8_t *)&magic, 4) == 4 && f.write((uint8_t *)&n, 4) == 4 &&
            f.write((uint8_t *)&trailHead, 2) == 2 && f.write((uint8_t *)&trailN, 2) == 2 &&
            f.write((uint8_t *)trail, sizeof(trail)) == sizeof(trail);
  f.close();
  if (ok) { LittleFS.remove(TRAIL_FILE); LittleFS.rename("/trail.tmp", TRAIL_FILE); }
}

void loadTrail() {
  if (!fsOk || !LittleFS.exists(TRAIL_FILE)) return;
  File f = LittleFS.open(TRAIL_FILE, "r");
  if (!f) return;
  uint32_t magic = 0, n = 0; uint16_t head = 0, cnt = 0;
  if (f.read((uint8_t *)&magic, 4) == 4 && magic == TRAIL_MAGIC && f.read((uint8_t *)&n, 4) == 4 && n == TRAIL_N &&
      f.read((uint8_t *)&head, 2) == 2 && f.read((uint8_t *)&cnt, 2) == 2 && head < TRAIL_N && cnt <= TRAIL_N &&
      f.read((uint8_t *)trail, sizeof(trail)) == sizeof(trail)) {
    trailHead = head; trailN = cnt;
    for (auto &p : trail) if (p.st == 1) p.st = 3;   // Antwortfenster war beim Ausschalten offen
  } else memset(trail, 0, sizeof(trail));
  f.close();
}

TrailPt *trailLast() { return trailN ? &trail[(trailHead + TRAIL_N - 1) % TRAIL_N] : nullptr; }

// ---- 0.7.1: neue Hexe der letzten 24 h (übersteht Neustarts) ----
// Hex = nächstes geladenes Hex-Zentrum (<= 460 m, H3 Stufe 8), sonst ~0,9-km-Raster.
struct HexVisit { uint32_t key, at; };
#define HEX24_N 400
#define HEX24_FILE "/hex24.bin"
#define HEX24_MAGIC 0x50485831u   // "PHX1"
HexVisit hexv[HEX24_N]; int hexvN = 0;

void saveHex24() {
  if (!fsOk) return;
  File f = LittleFS.open("/hex24.tmp", "w");
  if (!f) return;
  uint32_t magic = HEX24_MAGIC, n = hexvN;
  bool ok = f.write((uint8_t *)&magic, 4) == 4 && f.write((uint8_t *)&n, 4) == 4 &&
            f.write((uint8_t *)hexv, n * sizeof(HexVisit)) == n * sizeof(HexVisit);
  f.close();
  if (ok) { LittleFS.remove(HEX24_FILE); LittleFS.rename("/hex24.tmp", HEX24_FILE); }
}

void loadHex24() {
  hexvN = 0;
  File f = LittleFS.open(HEX24_FILE, "r");
  if (!f) return;
  uint32_t magic = 0, n = 0;
  if (f.read((uint8_t *)&magic, 4) == 4 && magic == HEX24_MAGIC && f.read((uint8_t *)&n, 4) == 4 && n <= HEX24_N &&
      f.read((uint8_t *)hexv, n * sizeof(HexVisit)) == n * sizeof(HexVisit)) hexvN = n;
  f.close();
}

uint32_t hexKeyAt(double lat, double lon) {
  float c = cosf((float)(lat * DEG_TO_RAD)), bd = 0.46f; int best = -1;
  for (int i = 0; i < cellN; i++) {
    float dy = (float)(cells[i].lat / 1e6 - lat) * 111.2f; if (fabsf(dy) > bd) continue;
    float dx = (float)(cells[i].lon / 1e6 - lon) * 111.2f * c; if (fabsf(dx) > bd) continue;
    float d = sqrtf(dx * dx + dy * dy); if (d < bd) { bd = d; best = i; }
  }
  if (best >= 0) return 0x80000000u | (((uint32_t)cells[best].lat * 2654435761u) ^ (uint32_t)cells[best].lon);
  int32_t r = (int32_t)floor(lat / 0.008), col = (int32_t)floor(lon / 0.013);
  return ((uint32_t)(r & 0x7FFF) << 16) | (uint32_t)(col & 0xFFFF);
}

void hex24Prune() {
  uint32_t now = nowEpoch(); if (!now) return;
  int j = 0;
  for (int i = 0; i < hexvN; i++) if (hexv[i].at + 86400 > now && hexv[i].at <= now + 600) hexv[j++] = hexv[i];
  hexvN = j;
}

void hexVisit(double lat, double lon) {
  uint32_t now = nowEpoch(); if (!now) return;          // ohne Uhrzeit kein 24-h-Fenster
  hex24Prune();
  uint32_t key = hexKeyAt(lat, lon);
  for (int i = 0; i < hexvN; i++) if (hexv[i].key == key) return;   // in 24 h schon gezählt
  if (hexvN >= HEX24_N) { memmove(hexv, hexv + 1, (HEX24_N - 1) * sizeof(HexVisit)); hexvN--; }
  hexv[hexvN++] = {key, now};
  saveHex24();
}

int hex24Count() { hex24Prune(); return hexvN; }

void trailAdd(double lat, double lon, uint32_t seq, bool ask) {
  hexVisit(lat, lon);
  TrailPt &p = trail[trailHead];
  p.lat = (int32_t)lround(lat * 1e6); p.lon = (int32_t)lround(lon * 1e6); p.seq = seq; p.st = ask ? 1 : 0;
  trailHead = (trailHead + 1) % TRAIL_N;
  if (trailN < TRAIL_N) trailN++;
  if (!ask) saveTrail();                       // mit Frage: gesichert, wenn das Fenster zu ist
}

void trailHeard(uint32_t seq) {                // Antwort (auch verspätet) -> grün
  for (auto &p : trail) if (p.seq == seq && (p.st == 1 || p.st == 3)) { p.st = 2; dirty = true; }
}

void trailWindowClosed() {
  bool any = false;
  for (auto &p : trail) if (p.st == 1) { p.st = 3; any = true; }
  saveTrail();
  if (any) dirty = true;
}

void trailClear() { memset(trail, 0, sizeof(trail)); trailHead = trailN = 0; saveTrail(); }

void loadAll() {
  Settings s;
  size_t got = prefs.getBytes("cfg", &s, sizeof(s));
  if (s.mapInterval < 60) s.mapInterval = 60;
  if (s.txDbm > MAX_TX_DBM) s.txDbm = MAX_TX_DBM;
  if (got == sizeof(s) && s.magic == 0x52) cfg = s;
  else {
    SettingsV1 o;
    if (prefs.getBytes("cfg", &o, sizeof(o)) == sizeof(o) && o.magic == 0x51) {
      cfg.txDbm = o.txDbm; cfg.mapSf = o.mapSf; cfg.mapInterval = o.mapInterval;
      cfg.mapMinDist = o.mapMinDist; cfg.msgFreq = o.msgFreq; cfg.msgSf = o.msgSf;
      saveSettings();
    }
  }
  // 0.5.6: Kanäle/Hör-SF sind fest (so senden die Nodes); alte, verstellte Werte zurücksetzen
  bool fix = cfg.msgFreq != DEF_MSG_FREQ || cfg.msgSf != DEF_MSG_SF || cfg.ackFreq != DEF_ACK_FREQ || cfg.mapSf > MAX_MAP_SF;
  cfg.msgFreq = DEF_MSG_FREQ; cfg.msgSf = DEF_MSG_SF; cfg.ackFreq = DEF_ACK_FREQ;
  if (cfg.mapSf > MAX_MAP_SF) cfg.mapSf = DEF_MAP_SF;
  if (fix) saveSettings();
  memset(contacts, 0, sizeof(contacts));
  prefs.remove("contacts");                 // Altlast aus 0.1/0.2 (NVS-Platz freigeben)
  fsOk = LittleFS.begin(true);
  loadContacts();
  // Sequenz darf nie zurückspringen (Server verwirft Duplikate): Sicherheitsabstand beim Start
  mapSeq = prefs.getUInt("mapseq", 0);
  replyEvery = constrain(prefs.getUChar("replyN", 3), 1, 6);
  mapZoom = min((int)prefs.getUChar("mapZ2", 4), ZOOM_N - 1);   // neuer Schlüssel: Stufen haben sich verschoben
  if (!loadCellsFrom(CELLS_FILE)) cellN = 0;
  loadTrail();
  loadHex24();
  loadSensors();
  if (mapSeq) { mapSeq += 10; prefs.putUInt("mapseq", mapSeq); }
  wifiSsid = prefs.getString("wssid", "");
  wifiPass = prefs.getString("wpass", "");
}

// Geräteschlüssel: einmalig erzeugt, bleibt im NVS (gerätegebunden)
void loadIdentity() {
  uint8_t seed[32];
  if (prefs.getBytes("seed", seed, 32) != 32) {
    uint8_t pool[64];
    esp_fill_random(pool, 32);
    for (int i = 32; i < 64; i++) pool[i] = radioOk ? radio.randomByte() : (uint8_t)esp_random();
    pc::sha256(pool, sizeof(pool), seed);   // ESP32-RNG + SX1262-Breitbandrauschen mischen
    memset(pool, 0, sizeof(pool));
    prefs.putBytes("seed", seed, 32);
  }
  pc::identityFromSeed(seed, me);
  memset(seed, 0, 32);
}

int findContact(const uint8_t id[8]) {
  for (int i = 0; i < MAX_CONTACTS; i++)
    if (contacts[i].used && memcmp(contacts[i].id, id, 8) == 0) return i;
  return -1;
}

bool keyLookup(const uint8_t id[8], uint8_t pub[32]) {
  int i = findContact(id);
  if (i < 0) return false;
  memcpy(pub, contacts[i].pub, 32);
  return true;
}

int addContact(const uint8_t pub[32], const char *name, float lat = NAN, float lon = NAN) {
  uint8_t id[8]; pc::nodeId(pub, id);
  int i = findContact(id);
  if (i >= 0) {
    bool ch = false;
    if (name && *name) { strlcpy(contacts[i].name, name, sizeof(contacts[i].name)); ch = true; }
    if (!isnan(lat) && !isnan(lon)) { contacts[i].lat = lat; contacts[i].lon = lon; ch = true; }
    if (ch) saveContacts();
    return i;
  }
  for (i = 0; i < MAX_CONTACTS; i++) if (!contacts[i].used) break;
  if (i == MAX_CONTACTS) return -1;
  memset(&contacts[i], 0, sizeof(Contact));
  memcpy(contacts[i].pub, pub, 32);
  memcpy(contacts[i].id, id, 8);
  if (name && *name) strlcpy(contacts[i].name, name, sizeof(contacts[i].name));
  else snprintf(contacts[i].name, sizeof(contacts[i].name), "GW %s", idShort(id).c_str());
  contacts[i].used = 1;
  contacts[i].lat = lat; contacts[i].lon = lon;
  saveContacts();
  return i;
}

// Entfernung zum Gateway in m, <0 = unbekannt
float distanceTo(int ci) {
  if (ci < 0 || isnan(contacts[ci].lat) || isnan(contacts[ci].lon) || !gps.location.isValid()) return -1;
  return TinyGPSPlus::distanceBetween(gps.location.lat(), gps.location.lng(), contacts[ci].lat, contacts[ci].lon);
}

String fmtDist(float m) {
  if (m < 0) return "";
  if (m < 1000) return String((int)(m / 10) * 10) + "m";
  return String(m / 1000.0f, m < 10000 ? 1 : 0) + "km";
}

int storeMsg(const uint8_t peer[8], const uint8_t id[8], uint32_t ts, MsgState st, const char *text) {
  int slot = inboxHead;
  inboxHead = (inboxHead + 1) % INBOX_SIZE;
  Msg &m = inbox[slot];
  memcpy(m.peer, peer, 8); memcpy(m.id, id, 8);
  m.ts = ts; m.state = st; m.used = 1;
  strlcpy(m.text, text, sizeof(m.text));
  if (sdOk) {
    File f = SD.open("/paul/messages.csv", FILE_APPEND);
    if (f) { f.printf("%lu,%s,%d,\"%s\"\n", (unsigned long)ts, idShort(peer).c_str(), (int)st, text); f.close(); }
  }
  dirty = true;
  return slot;
}

bool haveMsg(const uint8_t peer[8], const uint8_t id[8]) {
  for (auto &m : inbox)
    if (m.used && m.state == M_IN && !memcmp(m.peer, peer, 8) && !memcmp(m.id, id, 8)) return true;
  return false;
}

// Kontakte von SD importieren: /paul/contacts.csv, Zeilen "Name,PublicKeyBase64[,Lat,Lon]"
// Eine Zeile "Name,PublicKeyBase64[,Lat,Lon]" übernehmen; true = gültiger Kontakt
bool importContactLine(String line) {
  line.trim();
  int c = line.indexOf(',');
  if (c <= 0 || line.startsWith("#")) return false;
  int c2 = line.indexOf(',', c + 1);
  String key = c2 > 0 ? line.substring(c + 1, c2) : line.substring(c + 1);
  key.trim();
  float lat = NAN, lon = NAN;
  if (c2 > 0) {
    int c3 = line.indexOf(',', c2 + 1);
    if (c3 > 0) { lat = line.substring(c2 + 1, c3).toFloat(); lon = line.substring(c3 + 1).toFloat(); }
    if (lat == 0 && lon == 0) lat = lon = NAN;
  }
  uint8_t pub[48];
  return pc::b64decode(key.c_str(), pub, sizeof(pub)) == 32 && addContact(pub, line.substring(0, c).c_str(), lat, lon) >= 0;
}

void importSdContacts() {
  if (!sdOk) return;
  File f = SD.open("/paul/contacts.csv");
  if (!f) return;
  int n = 0;
  deferSave = true;
  while (f.available()) if (importContactLine(f.readStringUntil('\n'))) n++;
  deferSave = false;
  saveContacts();
  f.close();
  if (n) setStatus("SD: " + String(n) + " Kontakte importiert");
}

// ------------------------------------------------------------------ Funk
#if defined(ESP8266) || defined(ESP32)
ICACHE_RAM_ATTR
#endif
void onDio1() { rxFlag = true; }

// EU868-Teilbänder mit eigenem Budget pro rollierender Stunde
uint8_t bandOf(float f) {
  if (f >= 865.0f && f < 868.0f) return 0;      // 1 %
  if (f >= 868.0f && f <= 868.6f) return 1;     // 1 %
  if (f >= 869.4f && f <= 869.65f) return 2;    // 10 %
  return 3;                                     // sonst konservativ 1 %
}
float bandBudget(uint8_t b) { return b == 2 ? 360.0f : 36.0f; }

float dutyUsed(int band = -1) {   // Sekunden Sendezeit der letzten Stunde (band -1 = alle)
  uint32_t now = millis();
  float sum = 0;
  int w = 0;
  for (int i = 0; i < txLogN; i++) {
    if (now - txLog[i].ms < 3600000UL) {
      txLog[w++] = txLog[i];
      if (band < 0 || txLog[i].band == band) sum += txLog[i].air;
    }
  }
  txLogN = w;
  return sum;
}

bool dutyAllows(float freq, float air) { uint8_t b = bandOf(freq); return dutyUsed(b) + air <= bandBudget(b); }

void enableAntennaSwitch() {
  // PI4IOE5V6408 P0 -> SX_ANT_SW (nur dieses Bit anfassen)
  uint8_t hiz = M5.In_I2C.readRegister8(IOEXP_ADDR, IOEXP_REG_HIZ, 400000);
  uint8_t dir = M5.In_I2C.readRegister8(IOEXP_ADDR, IOEXP_REG_DIR, 400000);
  uint8_t outv = M5.In_I2C.readRegister8(IOEXP_ADDR, IOEXP_REG_OUT, 400000);
  M5.In_I2C.writeRegister8(IOEXP_ADDR, IOEXP_REG_OUT, outv | 0x01, 400000);
  M5.In_I2C.writeRegister8(IOEXP_ADDR, IOEXP_REG_DIR, dir | 0x01, 400000);
  M5.In_I2C.writeRegister8(IOEXP_ADDR, IOEXP_REG_HIZ, hiz & ~0x01, 400000);
}

void startRxAt(float freq, uint8_t sf) {
  radio.standby();
  radio.setFrequency(freq);
  radio.setSpreadingFactor(sf);
  rxFlag = false;
  radio.startReceive();
}

uint32_t beaconScanUntil = 0;   // 0.5.6: befristetes Hören auf SF12 (Beacons der Gateways)
bool beaconScan() { return beaconScanUntil && (int32_t)(beaconScanUntil - millis()) > 0; }
void startRx() { startRxAt(cfg.msgFreq, beaconScan() ? 12 : cfg.msgSf); }

bool radioInit() {
  enableAntennaSwitch();
  int st = radio.begin(cfg.msgFreq, LORA_BW, cfg.msgSf, LORA_CR, LORA_SYNC_PUBLIC, cfg.txDbm, LORA_PREAMBLE, LORA_TCXO_V, false);
  if (st != RADIOLIB_ERR_NONE) {
    Serial.printf("SX1262 begin (TCXO %.1f V) -> %d, versuche Quarz\n", LORA_TCXO_V, st);
    st = radio.begin(cfg.msgFreq, LORA_BW, cfg.msgSf, LORA_CR, LORA_SYNC_PUBLIC, cfg.txDbm, LORA_PREAMBLE, 0.0f, false);
  }
  if (st != RADIOLIB_ERR_NONE) { Serial.printf("SX1262 begin -> %d\n", st); return false; }
  radio.setDio2AsRfSwitch(true);
  radio.setCurrentLimit(140);
  radio.setCRC(2);
  radio.setRxBoostedGainMode(true);
  radio.setDio1Action(onDio1);
  startRx();
  return true;
}

// Sendet und kehrt in RX zurück. false = Duty-Cycle voll oder Fehler.
bool radioTx(float freq, uint8_t sf, const uint8_t *buf, size_t len) {
  if (!radioOk) return false;
  float air = pp::airtime(len, sf);
  if (!dutyAllows(freq, air)) { setStatus("Duty-Cycle voll (" + String(freq, 1) + ")"); return false; }
  radio.standby();
  radio.setFrequency(freq);
  radio.setSpreadingFactor(sf);
  radio.setOutputPower(cfg.txDbm);
  int st = radio.transmit(buf, len);
  if (txLogN < 128) txLog[txLogN++] = {millis(), air, bandOf(freq)};
  startRx();
  if (st != RADIOLIB_ERR_NONE) { setStatus("TX Fehler " + String(st)); return false; }
  return true;
}

// ------------------------------------------------------------------ Messenger
void sendAck(int ci, const uint8_t id[8], uint32_t frameTs) {
  uint8_t buf[PM3_OVERHEAD];
  uint32_t ts = clockValid ? nowEpoch() : frameTs;
  size_t n = pp::buildPm3(me, contacts[ci].pub, id, ts, nullptr, 0, true, buf);
  delay(150);
  if (n) radioTx(cfg.msgFreq, cfg.msgSf, buf, n);
}

bool startSend(int ci, const String &text) {
  if (out.active) { setStatus("Es wird noch gesendet ..."); return false; }
  if (!clockValid) { setStatus("Keine Uhrzeit - GPS-Fix abwarten"); return false; }
  if (beaconScan()) { setStatus("Erst Beacon-Suche beenden (Setup)"); return false; }
  if (!text.length() || text.length() > MAX_TEXT) return false;
  out = Outgoing();
  out.active = true;
  out.contact = ci;
  esp_fill_random(out.id, 8);
  out.len = text.length();
  memcpy(out.body, text.c_str(), out.len);
  out.nextAt = millis();
  out.msgSlot = storeMsg(contacts[ci].id, out.id, nowEpoch(), M_PENDING, text.c_str());
  return true;
}

void messengerLoop() {
  if (ackWindowUntil) return;          // während Mapper-Antworten nicht senden
  if (!out.active || (int32_t)(millis() - out.nextAt) < 0) return;
  Contact &c = contacts[out.contact];
  uint8_t sf = min(12, cfg.msgSf + out.attempt);
  if (out.attempt >= MSG_ATTEMPTS) {
    inbox[out.msgSlot].state = M_FAILED;
    out.active = false;
    setStatus("Nicht zugestellt (kein ACK)");
    return;
  }
  uint8_t buf[PM1_SIZE + 8];
  if (!c.introduced && !out.introDone) {
    // Gateway kennt unseren Schlüssel noch nicht -> signierte PM1-Vorstellung vorweg
    size_t n = pp::buildPm1Intro(me, c.id, out.id, nowEpoch(), buf);
    if (!radioTx(cfg.msgFreq, sf, buf, n)) { out.nextAt = millis() + 10000; return; }
    out.introDone = true;
    out.nextAt = millis() + 2500;
    setStatus("Schlüssel an " + String(c.name) + " gesendet");
    return;
  }
  uint8_t frame[PM3_OVERHEAD + MAX_TEXT];
  size_t n = pp::buildPm3(me, c.pub, out.id, nowEpoch(), out.body, out.len, false, frame);
  if (!n || !radioTx(cfg.msgFreq, sf, frame, n)) { out.nextAt = millis() + 10000; return; }
  out.attempt++;
  out.introDone = false;          // vor dem nächsten Versuch ggf. erneut vorstellen
  inbox[out.msgSlot].state = M_SENT;
  out.nextAt = millis() + ACK_WAIT_MS;
  setStatus("Gesendet (Versuch " + String(out.attempt) + ", SF" + String(sf) + ")");
}

void onHeard(const PmaResult &r, float rssi, float snr) {
  int slot = -1;
  for (int i = 0; i < MAX_HEARD; i++) if (heard[i].at && !memcmp(heard[i].node, r.node, 8)) slot = i;
  if (slot < 0) {   // freien oder ältesten Platz nehmen
    slot = 0;
    for (int i = 0; i < MAX_HEARD; i++) {
      if (!heard[i].at) { slot = i; break; }
      if (heard[i].at < heard[slot].at) slot = i;
    }
  }
  trailHeard(r.seq);
  Heard &h = heard[slot];
  memcpy(h.node, r.node, 8);
  h.upRssi = r.rssi; h.upSnr = r.snr; h.downRssi = (int16_t)rssi; h.downSnr = snr;
  h.seq = r.seq; h.at = millis(); h.epoch = nowEpoch();
  int ci = findContact(r.node);
  if (ci >= 0) { live[ci].rssi = rssi; live[ci].snr = snr; live[ci].heardAt = millis(); }
  if (sdOk) {
    File f = SD.open("/paul/heard.csv", FILE_APPEND);
    if (f) {
      f.printf("%lu,%lu,%s,%d,%.1f,%d,%.1f,%.7f,%.7f\n", (unsigned long)nowEpoch(), (unsigned long)r.seq,
               idShort(r.node).c_str(), r.rssi, r.snr, (int)rssi, snr,
               gps.location.isValid() ? gps.location.lat() : 0.0, gps.location.isValid() ? gps.location.lng() : 0.0);
      f.close();
    }
  }
  Serial.printf("HEARD %s seq %lu up %d/%.1f down %.0f/%.1f\n", idShort(r.node).c_str(), (unsigned long)r.seq,
                r.rssi, r.snr, rssi, snr);
  M5.Speaker.tone(3200, 30);
  dirty = true;
}

int heardCount(uint32_t withinMs) {
  int n = 0;
  for (auto &h : heard) if (h.at && millis() - h.at < withinMs) n++;
  return n;
}

void handleFrame(const uint8_t *buf, size_t len, float rssi, float snr) {
  PmaResult pr;
  if (pp::parsePma(me, buf, len, pr)) { onHeard(pr, rssi, snr); return; }
  if (handleSensorReply(buf, len, rssi, snr)) return;   // 0.7.3: Sensorwerte per Funk
  // ON5-Beacon: Gateway-Schlüssel lernen (Beacons laufen auf SF12 -> nur im SF12-Hörmodus)
  uint8_t pub[32]; uint32_t ts;
  if (pp::parseBeacon(buf, len, pub, ts)) {
    int ci = addContact(pub, nullptr);
    if (ci >= 0) { live[ci].rssi = rssi; live[ci].snr = snr; live[ci].heardAt = millis(); }
    if (!clockValid) setClock(ts, "Beacon");
    setStatus("Beacon von " + String(ci >= 0 ? contacts[ci].name : "?"));
    return;
  }
  Pm3Result r;
  Pm3Status st = pp::parsePm3(me, buf, len, keyLookup, r);
  if (st == PM3_NOT_PM3) return;
  if (len >= 12 && memcmp(buf, "PM3", 3) == 0) {   // jeder PM3 zeigt, welcher Node in Reichweite ist
    int ci = findContact(buf + 4);
    if (ci >= 0) { live[ci].rssi = rssi; live[ci].snr = snr; live[ci].heardAt = millis(); dirty = true; }
  }
  if (st == PM3_NOT_FOR_ME) return;
  if (st == PM3_UNKNOWN_SENDER) { setStatus("Nachricht von unbekanntem Node " + idShort(r.sender) + " (Schlüssel fehlt)"); return; }
  if (st != PM3_OK) { setStatus("PM3 ungültig/Auth-Fehler"); return; }
  int ci = findContact(r.sender);
  if (!clockValid) setClock(r.timestamp, "Gateway");
  if (r.kind == 2) {
    if (out.active && out.contact == ci && !memcmp(out.id, r.msgId, 8)) {
      inbox[out.msgSlot].state = M_DELIVERED;
      out.active = false;
      if (!contacts[ci].introduced) { contacts[ci].introduced = 1; saveContacts(); }
      setStatus("Zugestellt an " + String(contacts[ci].name));
    }
    return;
  }
  if (!haveMsg(r.sender, r.msgId)) {
    storeMsg(r.sender, r.msgId, r.timestamp, M_IN, r.text);
    M5.Speaker.tone(2600, 80);
    setStatus("Neue Nachricht von " + String(contacts[ci].name));
  }
  sendAck(ci, r.msgId, r.timestamp);      // auch bei Duplikat erneut bestätigen
}

void radioLoop() {
  if (!rxFlag || chargeMode) return;
  rxFlag = false;
  uint8_t buf[256];
  size_t len = radio.getPacketLength();
  int st = radio.readData(buf, len);
  float rssi = radio.getRSSI(), snr = radio.getSNR();
  radio.startReceive();
  if (st != RADIOLIB_ERR_NONE || len == 0 || len > 255) return;
  Serial.printf("RX %u B rssi %.0f snr %.1f\n", (unsigned)len, rssi, snr);
  lastRxAt = millis(); lastRxRssi = (int16_t)rssi; lastRxSnr = snr; lastRxLen = (uint8_t)len; dirty = true;
  handleFrame(buf, len, rssi, snr);
}

// ------------------------------------------------------------------ Mapper
void mapperLoop() {
  if (ackWindowUntil && (int32_t)(millis() - ackWindowUntil) >= 0) { ackWindowUntil = 0; startRx(); trailWindowClosed(); }
  if (!mapperOn && !sendNow && !pingReq) return;
  uint32_t now = millis();
  if (!gps.location.isValid() || gps.location.age() > 5000) { mapNote = "warte auf GPS-Fix"; return; }
  if (!clockValid) { mapNote = "warte auf Uhrzeit"; return; }
  if (mapNote.startsWith("warte")) mapNote = "bereit";
  if (ackWindowUntil || now - lastAttemptMs < 5000) return;     // im Antwortfenster nie senden
  double lat = gps.location.lat(), lon = gps.location.lng();
  double moved = TinyGPSPlus::distanceBetween(lat, lon, lastMapLat, lastMapLon);
  uint32_t since = lastMapTxMs ? now - lastMapTxMs : 0xFFFFFFFFUL;
  bool want = sendNow || pingReq || since >= cfg.mapInterval * 1000UL || (mapperOn && moved >= cfg.mapMinDist);
  if (!want) return;
  if (since < MAP_MIN_GAP_MS) {                                 // harte Untergrenze, auch für p / Ping
    if (sendNow || pingReq) mapNote = "nächster in " + String((MAP_MIN_GAP_MS - since) / 1000 + 1) + " s";
    return;
  }
  lastAttemptMs = now;
  uint8_t sf = pingReq ? 12 : cfg.mapSf;
  uint8_t buf[PMP_SIZE];
  float hdop = gps.hdop.isValid() ? gps.hdop.hdop() : 0;
  bool ask = pingReq || sendNow || framesSinceAsk == 255 || framesSinceAsk + 1 >= replyEvery;
  size_t n = pp::buildMapper(me, mapSeq + 1, nowEpoch(), lat, lon, (int)gps.altitude.meters(), hdop,
                             (uint8_t)gps.satellites.value(), cfg.txDbm, true, buf, ask);
  const int NF = sizeof(MAP_FREQS) / sizeof(MAP_FREQS[0]);
  float air = pp::airtime(n, sf);
  float freq = 0;
  for (int k = 0; k < NF; k++) {          // nächster Kanal mit freiem Budget (867er-Band zuerst)
    float f = MAP_FREQS[(mapFreqIdx + k) % NF];
    if (dutyAllows(f, air)) { freq = f; mapFreqIdx = (mapFreqIdx + k + 1) % NF; break; }
  }
  if (freq == 0) { mapNote = "Duty voll - wartet"; return; }
  if (!radioTx(freq, sf, buf, n)) { mapNote = "TX Fehler"; return; }
  lastMapTxMs = now; lastMapFreq = freq; lastMapSf = sf;
  mapSeq++; mapSent++;
  prefs.putUInt("mapseq", mapSeq);          // jeden Frame sichern (max. 1x pro Minute)
  lastMapLat = lat; lastMapLon = lon;
  trailAdd(lat, lon, mapSeq, ask);
  if (ask) {                              // Antwortfenster: Nodes antworten auf ackFreq mit unserem SF
    startRxAt(cfg.ackFreq, sf);
    ackWindowUntil = millis() + 2000 + ACK_SLOTS * (uint32_t)(1000 * pp::airtime(PMA_SIZE, sf) + 300) + 1000;
    framesSinceAsk = 0;
  } else if (framesSinceAsk < 254) framesSinceAsk++;
  mapNote = "#" + String(mapSeq) + (ask ? " ?" : "");
  if (pingReq) { pingReq = false; lastPingMs = now; setStatus("SF12-Ping gesendet - höre " +
                 String((ackWindowUntil - millis()) / 1000) + " s"); }
  sendNow = false;
  if (sdOk) {
    File f = SD.open("/paul/mapper.csv", FILE_APPEND);
    if (f) {
      f.printf("%lu,%lu,%.7f,%.7f,%d,%.1f,%u,%.1f,%u\n", (unsigned long)nowEpoch(), (unsigned long)mapSeq,
               lat, lon, (int)gps.altitude.meters(), hdop, (unsigned)gps.satellites.value(), freq, sf);
      f.close();
    }
  }
  dirty = true;
}

// ------------------------------------------------------------------ GPS
void gpsLoop() {
  while (GPSSerial.available()) gps.encode(GPSSerial.read());
  static uint32_t lastSync = 0;
  if (gps.date.isValid() && gps.time.isValid() && gps.date.year() >= 2024 && gps.time.age() < 1500 &&
      (!clockValid || strcmp(clockSource, "GPS") != 0 || millis() - lastSync > 600000UL)) {
    int64_t days = daysFromCivil(gps.date.year(), gps.date.month(), gps.date.day());
    uint32_t epoch = (uint32_t)(days * 86400 + gps.time.hour() * 3600 + gps.time.minute() * 60 + gps.time.second());
    setClock(epoch, "GPS");
    lastSync = millis();
  }
}

// ------------------------------------------------------------------ Anzeige
// 240x135. Schrift: FreeSans 9pt (proportional), Kopf fett, Tastenhilfen als kleine Tastenkappen.
// Farben wie paulnetwork.io (RGB565)
#define COL_BG      0x0041      // --bg     #050a0a
#define COL_HEAD    0x0881      // --bg2    #08100f
#define COL_CARD    0x08C2      // --panel  #0d1916
#define COL_SEL     0x1A47      //          #1d4a3a  gewählte Zeile
#define COL_LINE    0x2A27      // --line   #29453a
#define COL_LINE2   0x3AE9      // --line2  #3b5f4c
#define COL_GREEN   0x2E51      // --mint2  #29c98d
#define COL_MINT    0x77B8      // --mint   #75f7c1
#define COL_INK     0xF7BE      // --ink    #f1f7f5
#define COL_SOFT    0xA5D6      // --muted  #a3bbb1
#define COL_DIM     0x8D33      // --faint  #8da69b
#define COL_CYAN    0x66DC      // --cyan   #63dbe7
#define COL_AMBER   0xF62D      // --amber  #f1c76a
#define COL_ROSE    0xFC53      // --rose   #ff889b
#define F_BODY  (&fonts::FreeSans9pt7b)
#define F_BOLD  (&fonts::FreeSansBold9pt7b)
#define F_SMALL (&fonts::Font0)
#define BODY_Y  20              // erste Inhaltszeile
#define ROW_H   18
#define FOOT_Y  122
int contactCount();
int contactAt(int k);
void drawText();
void drawWifi();
void drawCharge();
void drawMap();
void scanMaps();
void syncContacts();
int batteryPercent();
String releaseFingerprint();
void splash(int pct, const char *step);
void wifiOff();
void progress(const String &msg);
bool wifiConnect();
bool fetchManifest();

// Text auf Pixelbreite kürzen (mit "..")
String fit(const String &s, int maxPx) {
  if (canvas.textWidth(s.c_str()) <= maxPx) return s;
  String t = s;
  while (t.length() > 1 && canvas.textWidth((t + "..").c_str()) > maxPx) t.remove(t.length() - 1);
  return t + "..";
}

// Die Schriften haben nur ASCII: Umlaute werden als Grundbuchstabe + zwei gezeichnete Punkte dargestellt.
String plainUml(const String &s, int16_t *pos, int &n) {
  String o; n = 0;
  const uint8_t *p = (const uint8_t *)s.c_str();
  while (*p) {
    if (p[0] == 0xC3 && p[1]) {
      char b = 0;
      switch (p[1]) {
        case 0xA4: b = 'a'; break; case 0xB6: b = 'o'; break; case 0xBC: b = 'u'; break;
        case 0x84: b = 'A'; break; case 0x96: b = 'O'; break; case 0x9C: b = 'U'; break;
      }
      if (b) { if (n < 12) pos[n++] = o.length(); o += b; }
      else if (p[1] == 0x9F) o += "ss";
      else o += '?';
      p += 2;
    } else if (*p >= 0x80) {
      o += '?'; p++;
      while ((*p & 0xC0) == 0x80) p++;
    } else o += (char)*p++;
  }
  return o;
}

int textWidthU(const String &s) { int16_t pos[12]; int n; return canvas.textWidth(plainUml(s, pos, n).c_str()); }

void drawUml(const String &plain, const int16_t *pos, int n, int x, int y, uint8_t d, uint16_t col) {
  canvas.setTextDatum(d);
  canvas.setTextColor(col);
  canvas.drawString(plain.c_str(), x, y);
  if (!n) return;
  int w = canvas.textWidth(plain.c_str()), h = canvas.fontHeight();
  int x0 = (d == middle_center) ? x - w / 2 : (d == middle_right) ? x - w : x;
  bool small = h <= 10;
  int top = y - h / 2;
  for (int k = 0; k < n; k++) {
    if (pos[k] >= (int)plain.length()) continue;
    char bc[2] = {plain[pos[k]], 0};
    int xl = x0 + canvas.textWidth(plain.substring(0, pos[k]).c_str());
    int wl = canvas.textWidth(bc);
    bool cap = bc[0] >= 'A' && bc[0] <= 'Z';
    int ds = small ? 1 : 2;
    int dy = small ? (cap ? top - 1 : top + 1) : (cap ? top : top + h * 3 / 20);
    int cx = xl + wl / 2, dd = max(ds, wl / 4);
    canvas.fillRect(cx - dd - ds / 2, dy, ds, ds, col);
    canvas.fillRect(cx + dd - ds / 2, dy, ds, ds, col);
  }
}

void txt(int x, int y, const String &s, uint16_t col, const lgfx::IFont *f = F_BODY, uint8_t d = middle_left, int maxPx = 236) {
  canvas.setFont(f);
  int16_t pos[12]; int n;
  String p = plainUml(s, pos, n);
  drawUml(fit(p, maxPx), pos, n, x, y, d, col);
  canvas.setTextDatum(top_left);
}

// --- kleine Symbole
void iconBattery(int x, int y, int pct) {
  uint16_t c = pct > 40 ? COL_GREEN : pct > 15 ? COL_AMBER : COL_ROSE;
  canvas.drawRoundRect(x, y, 18, 9, 2, COL_SOFT);
  canvas.fillRect(x + 18, y + 3, 2, 3, COL_SOFT);
  int w = constrain(pct, 0, 100) * 14 / 100;
  if (w > 0) canvas.fillRect(x + 2, y + 2, w, 5, c);
}

void iconGps(int x, int y, bool fix) {
  uint16_t c = fix ? COL_GREEN : COL_DIM;
  canvas.drawCircle(x, y, 4, c);
  canvas.fillCircle(x, y, 1, c);
  canvas.drawFastHLine(x - 7, y, 3, c); canvas.drawFastHLine(x + 5, y, 3, c);
  canvas.drawFastVLine(x, y - 7, 3, c); canvas.drawFastVLine(x, y + 5, 3, c);
}

// Signalbalken 0..4 aus SNR
int levelFromSnr(float snr) { return snr > 5 ? 4 : snr > 0 ? 3 : snr > -7 ? 2 : snr > -13 ? 1 : 0; }
// Balken nach RSSI (so wie man es vom Handy kennt); sehr schlechtes SNR kostet einen Balken
int levelFromSignal(int rssi, float snr) {
  int l = rssi > -80 ? 4 : rssi > -95 ? 3 : rssi > -107 ? 2 : rssi > -118 ? 1 : 0;
  if (snr < -10 && l > 1) l--;
  return l;
}
void iconBars(int x, int yBase, int level, uint16_t col) {
  for (int i = 0; i < 4; i++) {
    int h = 3 + i * 3;
    canvas.fillRect(x + i * 4, yBase - h, 3, h, i < level ? col : COL_LINE);
  }
}

void iconMast(int cx, int cy, uint16_t c) {   // kleiner Funkmast
  canvas.drawLine(cx, cy - 6, cx - 4, cy + 6, c);
  canvas.drawLine(cx, cy - 6, cx + 4, cy + 6, c);
  canvas.drawFastHLine(cx - 2, cy + 1, 5, c);
  canvas.drawArc(cx, cy - 6, 5, 4, 140, 220, c);
  canvas.drawArc(cx, cy - 6, 5, 4, 320, 359, c);
  canvas.drawArc(cx, cy - 6, 5, 4, 0, 40, c);
}

void iconPin(int cx, int cy, uint16_t c) {
  canvas.fillCircle(cx, cy - 3, 5, c);
  canvas.fillTriangle(cx - 4, cy - 1, cx + 4, cy - 1, cx, cy + 7, c);
  canvas.fillCircle(cx, cy - 3, 2, COL_CARD);
}

void iconChat(int cx, int cy, uint16_t c) {
  canvas.fillRoundRect(cx - 7, cy - 6, 14, 10, 3, c);
  canvas.fillTriangle(cx - 4, cy + 3, cx, cy + 3, cx - 5, cy + 7, c);
}

void iconHex(int cx, int cy, uint16_t c) {    // Kartenkachel: Sechseck mit Punkt
  int vx[6], vy[6];
  for (int k = 0; k < 6; k++) { vx[k] = cx + (int)roundf(7 * cosf(k * 1.0472f + 0.5236f)); vy[k] = cy + (int)roundf(7 * sinf(k * 1.0472f + 0.5236f)); }
  for (int k = 0; k < 6; k++) canvas.fillTriangle(cx, cy, vx[k], vy[k], vx[(k + 1) % 6], vy[(k + 1) % 6], c);
  canvas.fillCircle(cx, cy, 2, COL_CARD);
}

void iconGear(int cx, int cy, uint16_t c) {
  for (int k = 0; k < 8; k++) canvas.fillCircle(cx + (int)roundf(6 * cosf(k * 0.785f)), cy + (int)roundf(6 * sinf(k * 0.785f)), 2, c);
  canvas.fillCircle(cx, cy, 5, c);
  canvas.fillCircle(cx, cy, 2, COL_CARD);
}

// Tastenkappe + Bedeutung, liefert neue x-Position
int keycap(int x, const char *key, const char *label) {
  canvas.setFont(F_SMALL);
  int kw = canvas.textWidth(key) + 6;
  canvas.fillRoundRect(x, FOOT_Y + 1, kw, 11, 3, COL_LINE);
  canvas.setTextColor(COL_INK);
  canvas.setTextDatum(middle_center);
  canvas.drawString(key, x + kw / 2, FOOT_Y + 7);
  int16_t pos[12]; int n;
  String pl = plainUml(String(label), pos, n);
  drawUml(pl, pos, n, x + kw + 3, FOOT_Y + 7, middle_left, COL_DIM);
  canvas.setTextDatum(top_left);
  return x + kw + 3 + canvas.textWidth(pl.c_str()) + 8;
}

void header(const char *title) {
  canvas.fillScreen(COL_BG);
  canvas.fillRect(0, 0, 240, 17, COL_HEAD);
  canvas.fillRect(0, 17, 240, 1, COL_LINE);
  canvas.fillRect(0, 17, 60, 1, COL_GREEN);            // Akzent wie die Webseite
  // PAUL-Badge wie das Logo: grünes Feld, P in derselben Schrift wie der Titel ausgespart (0.7.1: vorher kleiner Pixel-P)
  canvas.setFont(F_BOLD);
  int pw = canvas.textWidth("P"), bw = pw + 5;
  canvas.fillRoundRect(1, 1, bw, 16, 3, COL_GREEN);
  txt(1 + bw / 2 + 1, 9, "P", COL_BG, F_BOLD, middle_center);
  bool word = !strncmp(title, "AUL", 3);                  // "P"-Badge + "AUL ..." = PAUL
  txt(bw + (word ? 2 : 5), 9, title, COL_INK, F_BOLD, middle_left, 140);
  int bat = batteryPercent();
  iconBattery(216, 4, bat);
  iconGps(204, 8, gps.location.isValid());
  char r[8];
  if (clockValid) {
    uint32_t t = nowEpoch() + 3600;  // MEZ (ohne Sommerzeit)
    snprintf(r, sizeof(r), "%02lu:%02lu", (unsigned long)(t / 3600 % 24), (unsigned long)(t / 60 % 60));
  } else strcpy(r, "--:--");
  txt(194, 9, r, COL_SOFT, F_SMALL, middle_right);
}

// Fußzeile: Statusmeldung (als Pille) oder Tastenhilfen
bool showToast() {
  if (!status.length() || millis() - statusAt > 6000) return false;
  canvas.fillRoundRect(2, FOOT_Y - 1, 236, 13, 6, 0x2943);   // dunkles Bernstein
  canvas.drawRoundRect(2, FOOT_Y - 1, 236, 13, 6, 0x7B04);
  txt(120, FOOT_Y + 6, status, COL_AMBER, F_SMALL, middle_center, 226);
  return true;
}

void card(int x, int y, int w, int h, bool sel = false) {
  canvas.fillRoundRect(x, y, w, h, 5, sel ? COL_SEL : COL_CARD);
  canvas.drawRoundRect(x, y, w, h, 5, sel ? COL_GREEN : COL_LINE);
  if (sel) canvas.fillRect(x + 1, y + 4, 2, h - 8, COL_MINT);   // Markierung links
}

void tile(int x, int y, const char *key, const char *title, const String &value, uint16_t vcol, int icon) {
  card(x, y, 116, 48);
  uint16_t ic = vcol == COL_DIM ? COL_DIM : COL_GREEN;
  if (icon == 0) iconPin(x + 14, y + 16, ic);
  else if (icon == 1) iconChat(x + 14, y + 16, ic);
  else if (icon == 2) iconMast(x + 14, y + 16, ic);
  else if (icon == 4) iconHex(x + 14, y + 16, ic);
  else iconGear(x + 14, y + 16, ic);
  txt(x + 27, y + 15, title, COL_INK, F_BOLD, middle_left, 70);
  txt(x + 8, y + 36, value, vcol, F_BODY, middle_left, 102);
  canvas.drawRoundRect(x + 100, y + 5, 12, 12, 3, COL_LINE2);
  txt(x + 106, y + 11, key, COL_SOFT, F_SMALL, middle_center);
}

void drawHome() {
  header("AUL Handheld");
  int unread = 0;
  for (auto &m : inbox) if (m.used && m.state == M_IN) unread++;
  int gw = heardCount(900000UL);
  tile(3, 21, "1", "Mapper", mapperOn ? (mapNote.startsWith("#") ? String("AN  " + mapNote) : String("AN")) : String("aus"),
       mapperOn ? COL_MINT : COL_DIM, 0);
  tile(121, 21, "2", "Chat", unread ? String(String(unread) + " neu") : String(String(contactCount()) + " Kontakte"),
       unread ? COL_AMBER : COL_DIM, 1);
  (void)gw;
  tile(3, 71, "3", "Karte", cellN ? String(String(cellN) + " Hexe") : String("noch leer"), cellN ? COL_MINT : COL_DIM, 4);
  tile(121, 71, "4", "Setup", radioOk && selfTestOk ? String("Funk OK") : String("FEHLER"),
       radioOk && selfTestOk ? COL_DIM : COL_ROSE, 3);
  if (homeHelp) drawHomeHelp();
  else if (!showToast()) { int x = keycap(3, "1-4", "öffnen"); keycap(x, "h", "Hilfe + alle Tasten"); }
}

void drawMapper() {
  header("Mapper");
  // Status-Pille + Fortschritt bis zum nächsten Senden
  uint16_t pc = mapperOn ? COL_GREEN : COL_LINE;
  canvas.fillRoundRect(3, 21, 60, 16, 8, pc);
  txt(33, 29, mapperOn ? "AN" : "AUS", mapperOn ? COL_BG : COL_SOFT, F_BOLD, middle_center);
  String info = mapperOn ? mapNote : String("Enter = starten");
  bool showFq = mapperOn && lastMapFreq > 0 && mapNote.startsWith("#");
  txt(68, 29, info, mapperOn ? COL_INK : COL_DIM, F_BODY, middle_left, showFq ? 98 : 168);
  if (showFq) txt(237, 29, String(lastMapFreq, 1) + " SF" + String(lastMapSf), COL_DIM, F_SMALL, middle_right);
  if (mapperOn && lastMapTxMs) {
    uint32_t el = millis() - lastMapTxMs, iv = cfg.mapInterval * 1000UL;
    int w = el >= iv ? 234 : (int)(234UL * el / iv);
    canvas.fillRect(3, 39, 234, 2, COL_LINE);
    canvas.fillRect(3, 39, w, 2, ackWindowUntil ? COL_CYAN : COL_GREEN);
  }
  // GPS
  if (gps.location.isValid())
    txt(3, 50, String(gps.location.lat(), 5) + ", " + String(gps.location.lng(), 5) + "   " +
        String(gps.satellites.value()) + " Sat", COL_SOFT, F_SMALL);
  else
    txt(3, 50, "Kein GPS-Fix (" + String(gps.satellites.value()) + " Sat) - ins Freie gehen", COL_AMBER, F_SMALL);
  // Gehört von: Tabelle mit Spaltenköpfen
  card(3, 54, 234, 66);
  int order[MAX_HEARD], n = 0;
  for (int i = 0; i < MAX_HEARD; i++) if (heard[i].at && millis() - heard[i].at < 900000UL) order[n++] = i;
  for (int a = 0; a < n; a++) for (int b = a + 1; b < n; b++)
    if (heard[order[b]].at > heard[order[a]].at) { int t = order[a]; order[a] = order[b]; order[b] = t; }
  txt(9, 61, n ? "Gehört von " + String(n) : String("Gehört von"), COL_DIM, F_SMALL, middle_left, 110);
  txt(158, 61, "RSSI", COL_DIM, F_SMALL, middle_right);
  txt(198, 61, "Entf.", COL_DIM, F_SMALL, middle_right);
  txt(234, 61, "Zeit", COL_DIM, F_SMALL, middle_right);
  canvas.drawFastHLine(7, 67, 226, COL_LINE);
  if (!n) {
    txt(120, 86, ackWindowUntil ? "warte auf Antworten ..." : "noch keine Antwort", COL_DIM, F_BODY, middle_center);
    if (lastRxAt)
      txt(120, 106, "letzter Empfang " + String(lastRxRssi) + " dBm vor " + String((millis() - lastRxAt) / 1000) + " s",
          COL_DIM, F_SMALL, middle_center);
  }
  const int rows = 3;
  heardScroll = constrain(heardScroll, 0, max(0, n - rows));
  for (int k = heardScroll; k < n && k < heardScroll + rows; k++) {
    Heard &h = heard[order[k]];
    int ci = findContact(h.node);
    int y = 77 + (k - heardScroll) * 16;
    uint32_t age = (millis() - h.at) / 1000;
    uint16_t c = age < 120 ? COL_GREEN : age < 300 ? COL_CYAN : COL_DIM;   // frisch / älter / alt
    iconBars(9, y + 5, levelFromSignal(h.upRssi, h.upSnr), c);
    txt(28, y, ci >= 0 ? String(contacts[ci].name) : idShort(h.node), age < 300 ? COL_INK : COL_DIM, F_BODY, middle_left, 92);
    txt(158, y, String(h.upRssi), c, F_BOLD, middle_right);
    String d = fmtDist(distanceTo(ci));
    txt(198, y, d.length() ? "~" + d : String("-"), COL_DIM, F_SMALL, middle_right);
    String tm = "--:--";
    if (h.epoch) {
      char b[8]; uint32_t t = h.epoch + 3600;
      snprintf(b, sizeof(b), "%02lu:%02lu", (unsigned long)(t / 3600 % 24), (unsigned long)(t / 60 % 60));
      tm = b;
    }
    txt(234, y, tm, COL_DIM, F_SMALL, middle_right);
  }
  if (n > rows) {   // Scroll-Pfeile
    if (heardScroll > 0) canvas.fillTriangle(226, 58, 222, 64, 230, 64, COL_INK);
    if (heardScroll + rows < n) canvas.fillTriangle(226, 118, 222, 112, 230, 112, COL_INK);
  }
  if (n > 0 && n < 3)
    txt(120, 112, "Nur Nodes mit Rückweg. Alle Hörer: Webkarte", COL_DIM, F_SMALL, middle_center);
  if (!showToast()) { int x = keycap(3, "Enter", mapperOn ? "stop" : "start"); x = keycap(x, "p", "senden");
    x = keycap(x, "f", "Ping"); keycap(x, "k", "Karte"); }
}

int contactCount() { int n = 0; for (auto &c : contacts) if (c.used) n++; return n; }
// Reihenfolge im Chat: zuerst Gateways in Reichweite (stärkstes zuerst), dann alle anderen alphabetisch
bool inRange(int i) { return live[i].heardAt && millis() - live[i].heardAt < 900000UL; }
void buildContactOrder() {
  ordN = 0;
  for (int i = 0; i < MAX_CONTACTS; i++) if (contacts[i].used) ordIdx[ordN++] = i;
  for (int a = 0; a < ordN; a++) for (int b = a + 1; b < ordN; b++) {
    int x = ordIdx[a], y = ordIdx[b];
    bool rx = inRange(x), ry = inRange(y), swap;
    if (rx != ry) swap = ry;
    else if (rx) swap = live[y].rssi > live[x].rssi;
    else swap = strcasecmp(contacts[y].name, contacts[x].name) < 0;
    if (swap) { ordIdx[a] = y; ordIdx[b] = x; }
  }
}
int contactAt(int k) {
  if (ordN < 0) buildContactOrder();
  return (k >= 0 && k < ordN) ? ordIdx[k] : -1;
}

void drawContacts() {
  header("Chat");
  int n = contactCount();
  if (!n) {
    card(3, 22, 234, 96);
    txt(120, 36, "Noch keine Gateways", COL_AMBER, F_BOLD, middle_center);
    txt(10, 58, "Setup (4) -> WLAN wählen,", COL_SOFT, F_BODY);
    txt(10, 78, "dann 'Gateways laden'.", COL_SOFT, F_BODY);
    txt(10, 98, "Danach geht alles ohne WLAN.", COL_DIM, F_BODY);
  }
  const int VIS = 5;
  int first = max(0, sel - (VIS - 1));
  for (int k = first; k < n && k < first + VIS; k++) {
    int i = contactAt(k);
    if (i < 0) break;
    int y = 21 + (k - first) * 20;
    if (k == sel) card(2, y, 236, 19, true);
    bool on = inRange(i);
    if (k > 0 && !on && inRange(contactAt(k - 1))) canvas.drawFastHLine(8, y, 224, COL_LINE2);   // Trenner
    iconBars(8, y + 14, on ? levelFromSignal(live[i].rssi, live[i].snr) : 0, COL_GREEN);
    txt(28, y + 10, String(contacts[i].name) + (contacts[i].introduced ? "" : " *"), k == sel ? COL_INK : COL_SOFT,
        F_BODY, middle_left, 150);
    String d = fmtDist(distanceTo(i));
    txt(234, y + 10, d.length() ? d : (on ? String(String(live[i].rssi) + " dBm") : String("")), COL_DIM, F_SMALL, middle_right);
  }
  if (!showToast()) { int x = keycap(3, "; .", "wählen"); x = keycap(x, "Enter", "Chat"); keycap(x, "Esc", "zurück"); }
}

// Text in Zeilen umbrechen (Pixelbreite)
int wrapText(const String &s, int maxPx, String *out, int maxLines) {
  canvas.setFont(F_BODY);
  int n = 0; String cur;
  int i = 0;
  while (i < (int)s.length() && n < maxLines) {
    int sp = s.indexOf(' ', i);
    String word = sp < 0 ? s.substring(i) : s.substring(i, sp + 1);
    i = sp < 0 ? s.length() : sp + 1;
    if (textWidthU(cur + word) > maxPx && cur.length()) { out[n++] = cur; cur = ""; }
    while (textWidthU(word) > maxPx && n < maxLines) {   // sehr lange Wörter hart trennen
      int k = word.length();
      while (k > 1 && (textWidthU(word.substring(0, k)) > maxPx || (word[k] & 0xC0) == 0x80)) k--;
      out[n++] = word.substring(0, k); word = word.substring(k);
    }
    cur += word;
  }
  if (cur.length() && n < maxLines) out[n++] = cur;
  return n;
}

void drawChat() {
  Contact &c = contacts[chatContact];
  header(c.name);
  // Sprechblasen von unten nach oben
  int y = 101;
  canvas.setClipRect(0, 18, 240, 84);                    // Blasen nie über Kopf oder Eingabe
  for (int k = INBOX_SIZE - 1; k >= 0 && y > 22; k--) {
    int s = (inboxHead + k) % INBOX_SIZE;
    Msg &m = inbox[s];
    if (!m.used || memcmp(m.peer, c.id, 8)) continue;
    String lines[4];
    int nl = wrapText(String(m.text), 170, lines, 4);
    int h = nl * 16 + 4, w = 0;
    canvas.setFont(F_BODY);
    for (int l = 0; l < nl; l++) w = max(w, textWidthU(lines[l]));
    w += 12;
    bool in = m.state == M_IN;
    int x = in ? 3 : 237 - w - (in ? 0 : 10);
    y -= h;
    uint16_t bg = in ? 0x1944 : (m.state == M_FAILED ? 0x48E4 : COL_SEL);
    canvas.fillRoundRect(x, y, w, h, 6, bg);
    if (!in) canvas.drawRoundRect(x, y, w, h, 6, m.state == M_FAILED ? COL_ROSE : 0x2B6B);
    for (int l = 0; l < nl; l++) txt(x + 6, y + 10 + l * 16, lines[l], COL_INK, F_BODY);
    if (!in) {   // Zustellstatus rechts neben der Blase
      int sx = x + w + 2, sy = y + h - 7;
      if (m.state == M_DELIVERED) { canvas.drawLine(sx, sy, sx + 2, sy + 3, COL_GREEN); canvas.drawLine(sx + 2, sy + 3, sx + 7, sy - 3, COL_GREEN); }
      else if (m.state == M_FAILED) txt(sx + 3, sy, "x", COL_ROSE, F_SMALL, middle_center);
      else canvas.drawCircle(sx + 3, sy, 3, COL_DIM);
    }
    y -= 3;
  }
  canvas.clearClipRect();
  // Eingabefeld
  canvas.fillRect(0, 103, 240, 32, COL_BG);
  canvas.fillRect(0, 102, 240, 1, COL_LINE);
  canvas.fillRoundRect(2, 104, 236, 17, 6, COL_CARD);
  canvas.drawRoundRect(2, 104, 236, 17, 6, out.active ? COL_DIM : COL_GREEN);
  canvas.setFont(F_BODY);
  String in = input;
  while (in.length() && canvas.textWidth((in + "_").c_str()) > 224) in.remove(0, 1);
  txt(8, 112, in + ((millis() / 500) % 2 ? "_" : " "), COL_INK, F_BODY);
  if (!showToast()) { int x = keycap(3, "Enter", "senden"); x = keycap(x, "Del", "löschen"); keycap(x, "Esc", "");
    txt(237, FOOT_Y + 7, String(input.length()) + "/120", COL_DIM, F_SMALL, middle_right); }
}

void drawInfo() {
  header("Identität");
  char b64[48]; pc::b64encode(me.pub, 32, b64);
  card(3, 21, 234, 98);
  txt(9, 29, "Mapper-ID", COL_DIM, F_SMALL);
  txt(9, 42, String(me.idHex), COL_MINT, F_BOLD);
  txt(9, 57, "Public Key", COL_DIM, F_SMALL);
  txt(9, 68, String(b64).substring(0, 22), COL_GREEN, &fonts::Font2);
  txt(9, 83, String(b64).substring(22), COL_GREEN, &fonts::Font2);
  canvas.drawFastHLine(9, 94, 222, COL_LINE);
  txt(9, 102, "v" + String(FW_VERSION).substring(14) + (sdOk ? "  SD ok" : "  keine SD") + "  Akku " +
      String(M5.Power.getBatteryVoltage() / 1000.0f, 2) + " V", COL_DIM, F_SMALL);
  txt(9, 112, "SD: " + sdInfo, sdOk ? COL_DIM : COL_AMBER, F_SMALL, middle_left, 224);
  if (!showToast()) { int x = keycap(3, "Esc", "zurück"); txt(x, FOOT_Y + 7, "ID als Mapper eintragen", COL_DIM, F_SMALL, middle_left, 236 - x); }
}

const char *setNames[] = {"Sendeleistung", "Mapper SF", "Intervall", "Mindestweg", "Antworten", "Beacon-Suche",
                          "WLAN", "Gateways", "Grundkarte", "SD formatieren", "Firmware", "Gerätesperre"};
const int SET_N = 12;
enum { SET_REPLY = 4, SET_BEACON = 5, SET_WIFI = 6, SET_SYNC = 7, SET_MAPS = 8, SET_SDFMT = 9, SET_FW = 10, SET_LOCK = 11 };
bool lockSet();
void sdFormatAction();
uint32_t sdFmtAskMs = 0;
struct MapOffer;
extern int offerN, offerSel, pmapN; extern bool offersLoaded;
void mapLayerInvalidate();
String offerLabel();
String offerSize();
bool offerSelInstalled();
bool offerAll();
void mapListAction();
// Antworten, die eine Node pro Stunde für uns übrig hat (Node-Budget 10 s/h)
int nodeRepliesPerHour(uint8_t sf) { return (int)(NODE_ACK_BUDGET_S / (pp::airtime(PMA_SIZE, sf) + 0.05f)); }

String setValue(int i) {
  switch (i) {
    case 0: return String((int)cfg.txDbm) + " dBm";
    case 1: {
      float air = pp::airtime(PMP_SIZE, cfg.mapSf);
      return "SF" + String(cfg.mapSf) + " (" + String(air, 1) + "s)";
    }
    case 2: return String(cfg.mapInterval) + " s";
    case 3: return String(cfg.mapMinDist) + " m";
    case SET_REPLY: return replyEvery == 1 ? String("jeder Frame") : String("jeder " + String(replyEvery) + ".");
    case SET_BEACON: return beaconScan() ? String("noch " + String((beaconScanUntil - millis()) / 60000 + 1) + " min") : String("aus");
    case SET_WIFI: return wifiSsid.length() ? wifiSsid : String("nicht gesetzt");
    case SET_SYNC: return String(String(contactCount()) + " bekannt");
    case SET_SDFMT: return sdOk ? String(String((uint32_t)(SD.totalBytes() >> 30)) + " GB ok") : String("keine SD");
    case SET_MAPS: return offersLoaded && offerN ? offerLabel() : pmapN ? String(String(pmapN) + " auf SD") : String(sdOk ? "keine" : "keine SD");
    case SET_LOCK: return lockSet() ? String("an") : String("aus");
    default: return updAvailable ? String(updVersion + " da!") : String(FW_VERSION).substring(14);
  }
}

void changeSetting(int i, int d) {
  switch (i) {
    case 0: cfg.txDbm = constrain(cfg.txDbm + d, 2, MAX_TX_DBM); break;
    case 1: cfg.mapSf = constrain(cfg.mapSf + d, 7, MAX_MAP_SF); break;
    case 2: cfg.mapInterval = constrain((int)cfg.mapInterval + d * 10, 60, 900); break;
    case 3: cfg.mapMinDist = constrain((int)cfg.mapMinDist + d * 10, 0, 1000); break;
    case SET_REPLY: replyEvery = constrain(replyEvery + d, 1, 6); prefs.putUChar("replyN", replyEvery); return;
    case SET_MAPS: { int n = offerN > 1 ? offerN + 1 : offerN; if (n) offerSel = (offerSel + d + n) % n; return; }
    default: return;          // WLAN / Laden: per Enter
  }
  saveSettings();
  if (radioOk && !ackWindowUntil) startRx();
}

void drawSettings() {
  header("Setup");
  const int VIS = 5;
  int first = max(0, min(sel - 2, SET_N - VIS));
  for (int k = first; k < first + VIS && k < SET_N; k++) {
    int y = 21 + (k - first) * 20;
    if (k == sel) card(2, y, 236, 19, true);
    txt(9, y + 10, setNames[k], k == sel ? COL_INK : COL_SOFT, F_BODY, middle_left, 128);
    uint16_t vc = (k == SET_BEACON && beaconScan()) ? COL_AMBER : (k == sel ? COL_MINT : COL_DIM);
    txt(234, y + 10, setValue(k), vc, F_BODY, middle_right, 96);
  }
  if (!showToast()) {
    // Hinweis zum gewählten Punkt
    String hint;
    switch (sel) {
      case 0: hint = "max 13 dBm = 14 dBm ERP"; break;
      case 1: hint = String(pp::airtime(PMP_SIZE, cfg.mapSf), 1) + " s, je Node ~" +
                     String(nodeRepliesPerHour(cfg.mapSf)) + " Antw./h"; break;
      case 2: case SET_REPLY: { int f = 3600 / cfg.mapInterval, q = (f + replyEvery - 1) / replyEvery, r = nodeRepliesPerHour(cfg.mapSf);
                hint = String(f) + "/h, davon " + String(q) + " fragen" + (q > r ? ", max " + String(r) : String(" - ok")); break; }
      case 3: hint = "früher senden ab x m Bewegung"; break;
      case SET_BEACON: hint = beaconScan() ? "Suche beenden" : "10 min SF12 hören, Chat ruht"; break;
      case SET_WIFI: hint = "WLANs suchen"; break;
      case SET_SYNC: hint = "Gateways + Karte per WLAN laden"; break;
      case SET_SDFMT: hint = sdFmtAskMs && millis() - sdFmtAskMs < 8000 ? String("ACHTUNG: Enter = jetzt alles löschen")
                                                                     : String("FAT32, löscht ALLES auf der SD"); break;
      case SET_MAPS: hint = !sdOk ? String("Enter = SD-Karte suchen") : !offersLoaded || !offerN ? String("Kartenliste per WLAN holen")
                          : offerSelInstalled() ? offerSize() + ", installiert - Enter = neu"
                          : offerSize() + (offerAll() ? " - Enter = laden" : " - Enter = auf SD laden"); break;
      case SET_LOCK: hint = lockSet() ? "Enter = Sperre ausschalten" : "Enter = Passwort festlegen"; break;
      default: hint = "Update per WLAN suchen";
    }
    int x = sel >= SET_BEACON ? keycap(3, "Enter", "") : keycap(3, ", /", "ändern");
    txt(x, FOOT_Y + 7, hint, COL_DIM, F_SMALL, middle_left, 236 - x);
  }
}

void draw() {
  if (devLocked && screen != S_CHARGE) screen = S_LOCK;   // 0.7.6: gesperrt zeigt nur die Sperre
  switch (screen) {
    case S_HOME: drawHome(); break;
    case S_MAPPER: drawMapper(); break;
    case S_MAP: drawMap(); break;
    case S_SENSORS: drawSensors(); break;
    case S_TRACKERS: drawTrackers(); break;
    case S_LOCK: drawLock(); break;
    case S_CONTACTS: drawContacts(); break;
    case S_CHAT: drawChat(); break;
    case S_INFO: drawInfo(); break;
    case S_SETTINGS: drawSettings(); break;
    case S_TEXT: drawText(); return;
    case S_WIFI: drawWifi(); return;
    case S_CHARGE: drawCharge(); return;
  }
  canvas.pushSprite(0, 0);
}

// ---- 0.7.6: Gerätesperre ----
// Gespeichert wird nur Salz + Hash (SHA-256, 4000 Runden) im Flash, nie das Passwort selbst.
bool lockSet() { uint8_t h[32]; return prefs.getBytes("lockH", h, 32) == 32; }
void lockHash(const String &pw, const uint8_t salt[16], uint8_t out[32]) {
  uint8_t buf[16 + 32 + 64]; size_t n = min((size_t)pw.length(), (size_t)64);
  memcpy(buf, salt, 16); memset(buf + 16, 0, 32); memcpy(buf + 48, pw.c_str(), n);
  pc::sha256(buf, 48 + n, out);
  for (int i = 0; i < 4000; i++) { memcpy(buf + 16, out, 32); pc::sha256(buf, 48 + n, out); }
}
bool lockCheck(const String &pw) {
  uint8_t salt[16], want[32], got[32];
  if (prefs.getBytes("lockS", salt, 16) != 16 || prefs.getBytes("lockH", want, 32) != 32) return true;
  lockHash(pw, salt, got);
  uint8_t d = 0; for (int i = 0; i < 32; i++) d |= got[i] ^ want[i];
  return d == 0;
}
void lockStore(const String &pw) {
  uint8_t salt[16], h[32]; esp_fill_random(salt, 16);
  lockHash(pw, salt, h);
  prefs.putBytes("lockS", salt, 16); prefs.putBytes("lockH", h, 32);
}
void lockNow() { if (lockSet()) { devLocked = true; screen = S_LOCK; input = ""; homeHelp = false; dirty = true; } }

void drawLock() {
  canvas.fillScreen(COL_BG);
  header("Gesperrt");
  card(3, 24, 234, 66);
  txt(120, 38, "Passwort eingeben", COL_SOFT, F_BODY, middle_center);
  canvas.drawRoundRect(9, 52, 222, 20, 6, COL_GREEN);
  String dots; for (unsigned i = 0; i < input.length(); i++) dots += "*";
  txt(120, 62, dots + ((millis() / 500) % 2 ? "_" : " "), COL_INK, F_BODY, middle_center);
  if (lockWaitUntil && (int32_t)(lockWaitUntil - millis()) > 0)
    txt(120, 102, "Zu viele Versuche - warte " + String((lockWaitUntil - millis()) / 1000 + 1) + " s", COL_ROSE, F_SMALL, middle_center);
  else if (lockFails) txt(120, 102, "Falsch (" + String(lockFails) + ")", COL_ROSE, F_SMALL, middle_center);
  else txt(120, 102, "Aa halten = gross,  Del = löschen", COL_DIM, F_SMALL, middle_center);
  if (!showToast()) keycap(3, "Enter", "entsperren");
}

// ---- 0.7.6: h auf der Startseite = alle Tasten ----
void drawHomeHelp() {
  int x = 4, y = 22, w = 232, h = 110;
  canvas.fillRoundRect(x, y, w, h, 4, COL_BG);
  canvas.drawRoundRect(x, y, w, h, 4, COL_LINE2);
  static const char *k[][2] = {{"1", "Mapper"}, {"2", "Chat"}, {"3", "Karte"}, {"4", "Setup"}, {"s", "Sensoren"},
                               {"t", "Tracker"}, {"i", "meine ID"}, {"l", "Lademodus"}, {"z", "sperren"}, {"h", "Hilfe zu"}};
  for (int i = 0; i < 10; i++) {
    int col = i / 5, row = i % 5, xx = x + 8 + col * 114, yy = y + 10 + row * 13;
    txt(xx, yy, k[i][0], COL_MINT, F_SMALL, middle_left);
    txt(xx + 16, yy, k[i][1], COL_SOFT, F_SMALL, middle_left);
  }
  txt(x + 8, y + 80, "Karte: h = eigene Hilfe", COL_DIM, F_SMALL, middle_left);
  txt(x + 8, y + 93, "Esc = immer zurück zur Startseite", COL_DIM, F_SMALL, middle_left);
}

void drawText() {
  bool lk = textTarget >= 2;
  header(lk ? "Gerätesperre" : "WLAN");
  card(3, 22, 234, 50);
  txt(10, 36, textTarget == 0 ? "WLAN-Name (SSID):" : textTarget == 1 ? "WLAN-Passwort:" : textTarget == 2 ? "Neues Passwort:"
              : textTarget == 3 ? "Passwort wiederholen:" : "Aktuelles Passwort:", COL_SOFT, F_BODY);
  canvas.drawRoundRect(9, 48, 222, 18, 6, COL_GREEN);
  canvas.setFont(F_BODY);
  String in = input;
  while (in.length() && canvas.textWidth((in + "_").c_str()) > 210) in.remove(0, 1);
  txt(15, 57, in + ((millis() / 500) % 2 ? "_" : " "), COL_INK, F_BODY);
  txt(10, 86, lk ? String(textTarget == 4 ? "Zum Ausschalten der Sperre" : "Mind. 4 Zeichen, Gross/klein zählt")
              : textTarget == 0 ? String("Genau wie am Handy, mit Gross/klein.") : ("für: " + wifiSsid), COL_DIM, F_SMALL);
  txt(10, 98, "Aa halten = gross,  Del = löschen", COL_DIM, F_SMALL);
  if (!showToast()) { int x = keycap(3, "Enter", textTarget == 0 || textTarget == 2 ? "weiter" : textTarget == 4 ? "ausschalten" : "speichern"); keycap(x, "Esc", "abbrechen"); }
  canvas.pushSprite(0, 0);
}

// ------------------------------------------------------------------ WLAN suchen und auswählen
void progress(const String &msg);
void scanWifi() {
  progress("Suche WLANs ...");
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  int n = WiFi.scanNetworks();
  netN = 0;
  for (int i = 0; i < n && netN < MAX_NETS; i++) {
    String ss = WiFi.SSID(i);
    if (!ss.length()) continue;                         // versteckte Netze
    bool dup = false;
    for (int k = 0; k < netN; k++) if (netSsid[k] == ss) { dup = true; if (WiFi.RSSI(i) > netRssi[k]) netRssi[k] = WiFi.RSSI(i); }
    if (dup) continue;
    netSsid[netN] = ss; netRssi[netN] = WiFi.RSSI(i); netOpen[netN] = WiFi.encryptionType(i) == WIFI_AUTH_OPEN; netN++;
  }
  for (int a = 0; a < netN; a++) for (int b = a + 1; b < netN; b++)   // stärkstes zuerst
    if (netRssi[b] > netRssi[a]) {
      String t = netSsid[a]; netSsid[a] = netSsid[b]; netSsid[b] = t;
      int r = netRssi[a]; netRssi[a] = netRssi[b]; netRssi[b] = r;
      bool o = netOpen[a]; netOpen[a] = netOpen[b]; netOpen[b] = o;
    }
  WiFi.scanDelete();
  WiFi.mode(WIFI_OFF);
  status = ""; sel = 0; screen = S_WIFI;
}

void drawWifi() {
  header("WLAN wählen");
  int total = netN + 1;                                 // + "selbst eingeben"
  const int VIS = 5;
  int first = max(0, sel - (VIS - 1));
  for (int k = first; k < total && k < first + VIS; k++) {
    int y = 21 + (k - first) * 20;
    if (k == sel) card(2, y, 236, 19, true);
    if (k < netN) {
      int lvl = netRssi[k] > -55 ? 4 : netRssi[k] > -67 ? 3 : netRssi[k] > -78 ? 2 : 1;
      iconBars(8, y + 14, lvl, COL_GREEN);
      txt(28, y + 10, netSsid[k], k == sel ? COL_INK : COL_SOFT, F_BODY, middle_left, 150);
      txt(234, y + 10, netOpen[k] ? "offen" : "Passwort", COL_DIM, F_SMALL, middle_right);
    } else {
      txt(28, y + 10, "Name selbst eingeben ...", k == sel ? COL_INK : COL_DIM, F_BODY, middle_left, 200);
    }
  }
  if (!netN) txt(120, 60, "kein WLAN gefunden", COL_AMBER, F_BODY, middle_center);
  if (!showToast()) { int x = keycap(3, "; .", "wählen"); x = keycap(x, "Enter", "ok"); keycap(x, "Esc", "zurück"); }
  canvas.pushSprite(0, 0);
}

// ------------------------------------------------------------------ Gateways per WLAN laden
// GET CONTACTS_URL mit Mapper-Signatur: Headers X-Paul-Mapper (ID), X-Paul-Ts (Unix-Zeit),
// X-Paul-Sig = Base64(Ed25519("paul-contacts-v1|<ID>|<Ts>")). Antwort: CSV "Name,Key,Lat,Lon".
#define CONTACTS_URL "https://paulnetwork.io/v1/mapper/contacts.csv"

void wifiOff() { WiFi.disconnect(true); WiFi.mode(WIFI_OFF); netBusy = false; }

void progress(const String &msg) { setStatus(msg); draw(); }

bool wifiConnect() {
  // 0.6.4: TLS braucht viel zusammenhängenden Speicher -> Kartenebene (49 KB) solange freigeben
  netBusy = true;
  mapLayerFree();
  Serial.printf("HEAP frei %u, größter Block %u\n", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  if (!wifiSsid.length()) { setStatus("Erst WLAN einrichten (Setup -> WLAN)"); return false; }
  progress("WLAN " + wifiSsid + " ...");
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  WiFi.begin(wifiSsid.c_str(), wifiPass.length() ? wifiPass.c_str() : nullptr);
  uint32_t t0 = millis();
  int st = WiFi.status();
  while (st != WL_CONNECTED && millis() - t0 < (wifiQuick ? 8000UL : 20000UL)) {
    delay(200);
    st = WiFi.status();
    if (st == WL_NO_SSID_AVAIL && millis() - t0 > (wifiQuick ? 3000UL : 8000UL)) break;
    if (st == WL_CONNECT_FAILED) break;
  }
  if (st != WL_CONNECTED) {
    wifiOff();
    Serial.printf("WIFI fail ssid='%s' passlen=%u status=%d\n", wifiSsid.c_str(), wifiPass.length(), st);
    if (st == WL_NO_SSID_AVAIL) setStatus("WLAN '" + wifiSsid + "' nicht gefunden");
    else if (st == WL_CONNECT_FAILED) setStatus("WLAN: Passwort falsch?");
    else setStatus("WLAN: keine Verbindung (" + String(st) + ") - Passwort?");
    return false;
  }
  return true;
}

// 0.5.8: Coverage-Hexe um eine Position laden. Signatur wie Gateways, Text "paul-cells-v1|<ID>|<Ts>".
// Antwort wird erst in /cells.tmp geschrieben und geprüft; nur eine gültige Datei ersetzt die alte Karte.
// Rückgabe: Anzahl Hexe, sonst <0 (-HTTP-Code, -1 Verbindung, -2 Datei ungültig).
bool mapLoadCenter(double &lat, double &lon) {
  // 0.5.9: Karte verschoben -> um die Kartenmitte laden (so lässt sich jede Gegend holen)
  if (!mapFollow && !isnan(mapCLat)) { lat = mapCLat; lon = mapCLon; return true; }
  if (gps.location.isValid()) { lat = gps.location.lat(); lon = gps.location.lng(); return true; }
  if (!isnan(mapCLat)) { lat = mapCLat; lon = mapCLon; return true; }
  if (TrailPt *t = trailLast()) { lat = t->lat / 1e6; lon = t->lon / 1e6; return true; }
  if (cellN) { lat = cellsLat / 1e6; lon = cellsLon / 1e6; return true; }   // beim Start noch ohne GPS
  double sl = 0, so = 0; int k = 0;                                          // 0.6.8: Mitte der bekannten Gateways
  for (auto &c : contacts) if (c.used && !isnan(c.lat)) { sl += c.lat; so += c.lon; k++; }
  if (k) { lat = sl / k; lon = so / k; return true; }
  lat = 51.34; lon = 12.37; return true;                                     // Server liefert ohnehin 300 km
}

// ------------------------------------------------------------------ Sensoren (0.7.2)
// Eigene Sensoren (LHT52/LHT65N/TBOL100) des verknüpften Kontos: beim WLAN-Abgleich vom Server, gespeichert in
// /sensors.txt. Format siehe Server PAUL_MAPPER_SENSORS_V1 (L|, D|, H| Zeilen).
#define MAX_SENS 8
#define SENS_FILE "/sensors.txt"
struct SensVal { char eui[7]; char name[21]; char prof[16]; uint32_t lastSeen, obs; uint8_t viaRadio;
                 float temp, hum, probe, lux, bat; float ser[3][24]; uint32_t serT0; bool hasSer[3]; };
SensVal sens[MAX_SENS]; int sensN = 0, sensSel = 0; bool sensLinked = false, sensDetail = false; uint32_t sensAt = 0;
// 0.7.4: Tracker des Kontos (letzte Position)
#define MAX_TRK 8
struct TrkVal { char eui[7]; char name[21]; double lat, lon; uint32_t obs; int8_t bat; uint8_t viaRadio; };
TrkVal trk[MAX_TRK]; int trkN = 0, trkSel = 0;
bool mapTrk = false;   // 0.7.5: Karte als Tracker-Karte (von der Tracker-Seite geöffnet)
uint8_t sensKey[32]; bool sensKeyOk = false;       // 0.7.3: Funk-Schlüssel (per WLAN/TLS vom Server)
uint32_t sensQueryMs = 0, sensQueryTs = 0, sensWaitUntil = 0; bool sensManual = false; String sensVia;

static float sensF(const String &v) { return v.length() ? v.toFloat() : NAN; }

void parseSensorLine(const String &ln) {
  String f[12]; int n = 0, st = 0;
  while (n < 12) { int e = ln.indexOf('|', st); if (e < 0) { f[n++] = ln.substring(st); break; } f[n++] = ln.substring(st, e); st = e + 1; }
  if (f[0] == "L" && n >= 3) { sensLinked = f[1] == "1"; sensAt = f[2].toInt(); }
  else if (f[0] == "T" && n >= 8 && trkN < MAX_TRK) {
    TrkVal &t = trk[trkN++]; memset(&t, 0, sizeof(t));
    strncpy(t.eui, f[1].c_str(), 6); strncpy(t.name, f[2].c_str(), 20);
    t.lat = atof(f[4].c_str()); t.lon = atof(f[5].c_str()); t.obs = f[6].toInt(); t.bat = f[7].length() ? f[7].toInt() : -1;
  }
  else if (f[0] == "K" && n >= 2) sensKeyOk = f[1].length() == 64 && pc::fromHex(f[1].c_str(), sensKey, 32);
  else if (f[0] == "D" && n >= 11 && sensN < MAX_SENS) {
    SensVal &v = sens[sensN++]; memset(&v, 0, sizeof(v));
    strncpy(v.eui, f[1].c_str(), 6); strncpy(v.name, f[2].c_str(), 20); strncpy(v.prof, f[3].c_str(), 15);
    v.lastSeen = f[4].toInt(); v.temp = sensF(f[5]); v.hum = sensF(f[6]); v.probe = sensF(f[7]); v.lux = sensF(f[8]);
    v.bat = sensF(f[9]); v.obs = f[10].toInt();
  } else if (f[0] == "H" && n >= 6) {
    int k = f[2] == "temp" ? 0 : f[2] == "hum" ? 1 : f[2] == "probe" ? 2 : -1;
    for (int i = 0; i < sensN && k >= 0; i++) if (f[1] == sens[i].eui) {
      SensVal &v = sens[i]; v.serT0 = f[3].toInt(); v.hasSer[k] = true;
      String vals = f[5]; int a = 0;
      for (int j = 0; j < 24; j++) { int e = vals.indexOf(',', a); String x = e < 0 ? vals.substring(a) : vals.substring(a, e);
        v.ser[k][j] = sensF(x); a = e < 0 ? vals.length() : e + 1; }
    }
  }
}

bool loadSensorsFrom(const char *path) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  int n0 = sensN, t0 = trkN; sensN = 0; trkN = 0; sensLinked = false; bool ok = false;
  while (f.available()) { String ln = f.readStringUntil('\n'); ln.trim(); if (ln.length()) { parseSensorLine(ln); if (ln[0] == 'L') ok = true; } }
  f.close();
  if (!ok) { sensN = n0; trkN = t0; }
  return ok;
}
void loadSensors() { if (fsOk) loadSensorsFrom(SENS_FILE); }

int fetchSensors() {   // >= 0 Anzahl, -1 keine Verbindung, -2 ungültig, -3 nicht verknüpft, sonst -HTTP
  if (!fsOk) return -2;
  uint32_t ts = nowEpoch();
  String msg = String("paul-sensors-v1|") + me.idHex + "|" + String(ts);
  uint8_t sig[64]; pc::sign(me, (const uint8_t *)msg.c_str(), msg.length(), sig);
  char sigB64[96]; pc::b64encode(sig, 64, sigB64);
  progress("Sensoren laden ...");
  WiFiClientSecure client; client.setInsecure();
  HTTPClient http; http.setTimeout(15000);
  if (!http.begin(client, SENSORS_URL)) return -1;
  http.addHeader("X-Paul-Mapper", String(me.idHex));
  http.addHeader("X-Paul-Ts", String(ts));
  http.addHeader("X-Paul-Sig", String(sigB64));
  int code = http.GET(), res = code > 0 ? -code : -1;
  if (code == 200) {
    File f = LittleFS.open("/sensors.tmp", "w");
    int got = f ? http.writeToStream(&f) : -1;
    if (f) f.close();
    if (got > 0 && loadSensorsFrom("/sensors.tmp")) { LittleFS.remove(SENS_FILE); LittleFS.rename("/sensors.tmp", SENS_FILE); res = sensLinked ? sensN : -3; }
    else { LittleFS.remove("/sensors.tmp"); loadSensors(); res = -2; }
  }
  http.end(); client.stop();
  Serial.printf("SENSORS code %d -> %d\n", code, res);
  return res;
}

String sensAge(uint32_t t) {
  uint32_t now = nowEpoch();
  if (!t) return String("noch nie");
  if (!now) return String("?");
  uint32_t a = now > t ? now - t : 0;
  if (a < 120) return String("gerade eben");
  if (a < 3600) return String("vor ") + String(a / 60) + " min";
  if (a < 172800) return String("vor ") + String(a / 3600) + " h";
  return String("vor ") + String(a / 86400) + " Tg";
}

String sensNum(float v, int d, const char *unit) { return isnan(v) ? String("--") : String(v, d) + unit; }

// ---- 0.7.3: Sensorwerte per Funk über eine PAUL-Node ----
// Anfrage (80 B): E1 'P' 'M' 02 | ID 8 | ts u32 BE | Ed25519-Signatur über die ersten 16 B
// Antwort: E1 'P' 'R' 01 | Node 8 | ID 8 | ts 4 | ChaCha20-Poly1305(K, SHA256("PSR1"|ID|ts)[:12], AAD ID|ts)
#define SENS_AUTO_MS   600000UL   // Sensor-Seite offen: alle 10 min
#define SENS_MAP_MS    900000UL   // beim Mappen: alle 15 min
#define SENS_WAIT_MS   12000UL    // so lange auf die Antwort hören

bool sensorQuery(bool manual) {
  if (!sensKeyOk) { if (manual) setStatus("Erst einmal per WLAN laden (w)"); return false; }
  if (!clockValid) { if (manual) setStatus("Keine Uhrzeit - GPS oder WLAN"); return false; }
  if (!radioOk || ackWindowUntil) { if (manual) setStatus("Funk gerade belegt - gleich nochmal"); return false; }
  uint8_t f[80] = {0xE1, 'P', 'M', 2};
  memcpy(f + 4, me.id, 8);
  uint32_t ts = nowEpoch();
  if (ts <= sensQueryTs) ts = sensQueryTs + 1;               // Server nimmt nur neuere Zeitstempel
  f[12] = ts >> 24; f[13] = ts >> 16; f[14] = ts >> 8; f[15] = ts;
  pc::sign(me, f, 16, f + 16);
  uint8_t sf = cfg.mapSf;
  float air = pp::airtime(80, sf), freq = 0;
  const int NF = sizeof(MAP_FREQS) / sizeof(MAP_FREQS[0]);
  for (int k = 0; k < NF; k++) { float fr = MAP_FREQS[(mapFreqIdx + k) % NF]; if (dutyAllows(fr, air)) { freq = fr; mapFreqIdx = (mapFreqIdx + k + 1) % NF; break; } }
  if (freq == 0) { if (manual) setStatus("Duty voll - später nochmal"); return false; }
  if (!radioTx(freq, sf, f, 80)) { if (manual) setStatus("TX Fehler"); return false; }
  sensQueryTs = ts; sensQueryMs = millis(); sensManual = manual;
  startRxAt(cfg.ackFreq, sf);
  ackWindowUntil = millis() + SENS_WAIT_MS;                 // Mapper sendet in der Zeit nicht
  sensWaitUntil = ackWindowUntil;
  if (manual) setStatus("Sensoren per Funk abfragen ...");
  Serial.printf("SENSQ ts %lu %.1f MHz SF%u\n", (unsigned long)ts, freq, sf);
  return true;
}

bool handleSensorReply(const uint8_t *buf, size_t len, float rssi, float snr) {
  if (len < 24 + 1 + 16 || buf[0] != 0xE1 || buf[1] != 'P' || buf[2] != 'R' || buf[3] != 1) return false;
  if (memcmp(buf + 12, me.id, 8) != 0 || !sensKeyOk) return true;   // nicht für uns
  uint8_t aad[12]; memcpy(aad, buf + 12, 12);
  uint8_t nb[16] = {'P', 'S', 'R', '1'}; memcpy(nb + 4, aad, 12);
  uint8_t h[32]; pc::sha256(nb, 16, h);
  uint8_t pt[160]; size_t ctLen = len - 24;
  if (ctLen - 16 > sizeof(pt) || !pc::aeadDecrypt(sensKey, h, aad, 12, buf + 24, ctLen, pt)) {
    Serial.println("SENSR Entschlüsselung fehlgeschlagen"); return true;
  }
  uint32_t ts = (uint32_t)buf[20] << 24 | (uint32_t)buf[21] << 16 | (uint32_t)buf[22] << 8 | buf[23];
  int n = pt[0], got = 0;
  uint32_t now = nowEpoch() ? nowEpoch() : ts;
  for (int i = 0; i < n && 1 + 11 * (i + 1) <= (int)(ctLen - 16); i++) {
    const uint8_t *r = pt + 1 + 11 * i;
    char eui[7]; snprintf(eui, 7, "%02X%02X%02X", r[0], r[1], r[2]);
    uint16_t age = r[3] << 8 | r[4];
    int16_t t = (int16_t)(r[5] << 8 | r[6]), pr = (int16_t)(r[7] << 8 | r[8]);
    int k = -1;
    for (int j = 0; j < sensN; j++) if (!strcasecmp(sens[j].eui, eui)) k = j;
    if (k < 0 && sensN < MAX_SENS) { k = sensN++; memset(&sens[k], 0, sizeof(SensVal)); strcpy(sens[k].eui, eui);
      snprintf(sens[k].name, sizeof(sens[k].name), "Sensor %s", eui + 2); sens[k].lux = NAN; }
    if (k < 0) continue;
    SensVal &v = sens[k];
    v.temp = t == -32768 ? NAN : t / 10.0f; v.probe = pr == -32768 ? NAN : pr / 10.0f;
    v.hum = r[9] == 255 ? NAN : r[9]; v.bat = r[10] ? r[10] / 50.0f : NAN;
    v.obs = age == 65535 ? 0 : now - age * 60UL; v.viaRadio = 1;
    got++;
  }
  int off = 1 + 11 * n, gotT = 0;                    // 0.7.4: Tracker (eui 3 | Alter u16 | lat i32 | lon i32 | Akku i8)
  if (off < (int)(ctLen - 16)) {
    int nt = pt[off++];
    for (int i = 0; i < nt && off + 14 <= (int)(ctLen - 16); i++, off += 14) {
      const uint8_t *r = pt + off;
      char eui[7]; snprintf(eui, 7, "%02X%02X%02X", r[0], r[1], r[2]);
      uint16_t age = r[3] << 8 | r[4];
      int32_t la = (int32_t)((uint32_t)r[5] << 24 | (uint32_t)r[6] << 16 | (uint32_t)r[7] << 8 | r[8]);
      int32_t lo = (int32_t)((uint32_t)r[9] << 24 | (uint32_t)r[10] << 16 | (uint32_t)r[11] << 8 | r[12]);
      int k = -1;
      for (int j = 0; j < trkN; j++) if (!strcasecmp(trk[j].eui, eui)) k = j;
      if (k < 0 && trkN < MAX_TRK) { k = trkN++; memset(&trk[k], 0, sizeof(TrkVal)); strcpy(trk[k].eui, eui);
        snprintf(trk[k].name, sizeof(trk[k].name), "Tracker %s", eui + 2); }
      if (k < 0) continue;
      trk[k].lat = la / 1e6; trk[k].lon = lo / 1e6; trk[k].obs = now - age * 60UL; trk[k].bat = (int8_t)r[13]; trk[k].viaRadio = 1;
      gotT++;
    }
  }
  int ci = findContact(buf + 4);
  sensVia = ci >= 0 ? String(contacts[ci].name) : idShort(buf + 4);
  if (sensWaitUntil) { sensWaitUntil = 0; ackWindowUntil = millis(); }   // Fenster schließen
  setStatus(String(got) + " Sensor" + (got == 1 ? "" : "en") + (gotT ? ", " + String(gotT) + " Tracker" : String("")) + " per Funk über " + sensVia);
  Serial.printf("SENSR %d via %s rssi %.0f snr %.1f\n", got, sensVia.c_str(), rssi, snr);
  M5.Speaker.tone(2600, 40);
  dirty = true;
  return true;
}

void sensorLoop() {
  if (sensWaitUntil && (int32_t)(millis() - sensWaitUntil) >= 0) {
    sensWaitUntil = 0;
    if (sensManual) setStatus("Keine Antwort per Funk - keine Node in Reichweite?");
  }
  if (!sensKeyOk || !clockValid || ackWindowUntil) return;
  uint32_t since = sensQueryMs ? millis() - sensQueryMs : 0xFFFFFFFFUL;
  uint32_t newest = 0;
  for (int i = 0; i < sensN; i++) newest = max(newest, sens[i].obs);
  uint32_t newestT = 0;
  for (int i = 0; i < trkN; i++) newestT = max(newestT, trk[i].obs);
  bool stale = !newest || nowEpoch() - newest > 600;
  if (screen == S_TRACKERS) stale = !newestT || nowEpoch() - newestT > 600;
  if ((screen == S_SENSORS || screen == S_TRACKERS) && stale && since > 60000UL && since >= (sensQueryMs ? SENS_AUTO_MS : 0)) sensorQuery(false);
  else if (mapperOn && since >= SENS_MAP_MS && millis() - lastMapTxMs > 8000) sensorQuery(false);
}

// ---- 0.7.4: Tracker-Seite ----
String trkDist(const TrkVal &t) {
  if (!gps.location.isValid()) return String("ohne GPS");
  double d = TinyGPSPlus::distanceBetween(gps.location.lat(), gps.location.lng(), t.lat, t.lon);
  double c = TinyGPSPlus::courseTo(gps.location.lat(), gps.location.lng(), t.lat, t.lon);
  static const char *dir[8] = {"N", "NO", "O", "SO", "S", "SW", "W", "NW"};
  String km = d < 1000 ? String((int)d) + " m" : String(d / 1000.0, d < 10000 ? 1 : 0) + " km";
  km.replace(".", ",");
  return km + " " + dir[(int)((c + 22.5) / 45.0) % 8];
}

void drawTrackers() {
  header("Tracker");
  if (!trkN) {
    txt(120, 50, sensLinked ? "Keine Tracker im Konto" : "Handheld nicht verknüpft", COL_INK, F_BOLD, middle_center);
    txt(120, 72, "w = per WLAN laden", COL_DIM, F_BODY, middle_center);
    if (!showToast()) { int x = keycap(3, "w", "laden"); keycap(x, "Esc", "zurück"); }
    return;
  }
  trkSel = constrain(trkSel, 0, trkN - 1);
  int top = constrain(trkSel - 1, 0, max(0, trkN - 3));
  for (int i = top; i < min(trkN, top + 3); i++) {
    const TrkVal &t = trk[i];
    int y = 21 + (i - top) * 33;
    card(3, y, 234, 31, i == trkSel);
    bool old = nowEpoch() && t.obs && nowEpoch() - t.obs > 3 * 3600;
    txt(10, y + 9, t.name, old ? COL_DIM : COL_INK, F_BOLD, middle_left, 120);
    txt(231, y + 9, sensAge(t.obs) + (t.viaRadio ? "  Funk" : ""), old ? COL_AMBER : COL_DIM, F_SMALL, middle_right);
    txt(10, y + 23, trkDist(t), COL_CYAN, F_SMALL, middle_left);
    if (t.bat >= 0) txt(231, y + 23, String(t.bat) + " %", t.bat < 20 ? COL_ROSE : COL_DIM, F_SMALL, middle_right);
  }
  if (!showToast()) {
    if (sensWaitUntil) txt(120, FOOT_Y + 6, "frage per Funk ...", COL_CYAN, F_SMALL, middle_center);
    else { int x = keycap(3, "; .", "wählen"); x = keycap(x, "Enter", "Karte"); x = keycap(x, "f", "Funk"); keycap(x, "w", "WLAN"); }
  }
}

void drawSensorChart(int x, int y, int w, int h, const SensVal &v) {
  canvas.drawRoundRect(x, y, w, h, 3, COL_LINE);
  float lo = 1e9, hi = -1e9;
  for (int k : {0, 2}) if (v.hasSer[k]) for (float f : v.ser[k]) if (!isnan(f)) { lo = min(lo, f); hi = max(hi, f); }
  bool any = lo <= hi;
  if (any) { if (hi - lo < 2) { float m = (hi + lo) / 2; lo = m - 1; hi = m + 1; } }
  auto line = [&](const float *ser, float a, float b, uint16_t col) {
    int px = -1, py = 0;
    for (int j = 0; j < 24; j++) {
      if (isnan(ser[j])) { px = -1; continue; }
      int xx = x + 3 + j * (w - 6) / 23, yy = y + h - 4 - (int)((ser[j] - a) / (b - a) * (h - 8));
      if (px >= 0) { canvas.drawLine(px, py, xx, yy, col); canvas.drawLine(px, py + 1, xx, yy + 1, col); }
      else canvas.fillRect(xx - 1, yy - 1, 2, 2, col);
      px = xx; py = yy;
    }
  };
  if (v.hasSer[1]) line(v.ser[1], 0, 100, COL_CYAN);                  // Feuchte 0-100 %
  if (any && v.hasSer[2]) line(v.ser[2], lo, hi, COL_AMBER);           // Fühler
  if (any && v.hasSer[0]) line(v.ser[0], lo, hi, COL_GREEN);           // Temperatur
  if (any) {
    txt(x + 3, y + 5, String(hi, 1), COL_DIM, F_SMALL, middle_left);
    txt(x + 3, y + h - 6, String(lo, 1), COL_DIM, F_SMALL, middle_left);
  } else txt(x + w / 2, y + h / 2, "kein Verlauf", COL_DIM, F_SMALL, middle_center);
  txt(x + w - 3, y + h - 6, "24 h", COL_DIM, F_SMALL, middle_right);
}

void drawSensors() {
  header("Sensoren");
  if (!sensN) {
    txt(120, 50, sensLinked ? "Keine Sensoren im Konto" : "Handheld nicht verknüpft", COL_INK, F_BOLD, middle_center);
    txt(120, 72, sensLinked || sensAt ? "LHT52, LHT65N, TBOL100" : "w = per WLAN laden", COL_DIM, F_BODY, middle_center);
    if (!showToast()) { int x = keycap(3, "w", "laden"); keycap(x, "Esc", "zurück"); }
    return;
  }
  sensSel = constrain(sensSel, 0, sensN - 1);
  if (sensDetail) {
    const SensVal &v = sens[sensSel];
    txt(4, 28, v.name, COL_INK, F_BOLD, middle_left, 150);
    txt(236, 28, sensAge(v.obs ? v.obs : v.lastSeen), COL_DIM, F_SMALL, middle_right);
    int x = 4;
    txt(x, 44, sensNum(v.temp, 1, " C"), COL_GREEN, F_SMALL, middle_left); x += 52;
    if (!isnan(v.probe)) { txt(x, 44, "Fühler " + sensNum(v.probe, 1, " C"), COL_AMBER, F_SMALL, middle_left); x += 84; }
    if (!isnan(v.hum)) txt(x, 44, sensNum(v.hum, 0, " %"), COL_CYAN, F_SMALL, middle_left);
    drawSensorChart(3, 52, 234, 68, v);
    if (!showToast()) { int x2 = keycap(3, "; .", "Sensor"); x2 = keycap(x2, "Enter", "Liste"); keycap(x2, "w", "laden"); }
    return;
  }
  // Liste: 2 Karten sichtbar
  int top = constrain(sensSel - 1, 0, max(0, sensN - 2));
  for (int i = top; i < min(sensN, top + 2); i++) {
    const SensVal &v = sens[i];
    int y = 21 + (i - top) * 50;
    card(3, y, 234, 47, i == sensSel);
    txt(10, y + 9, v.name, COL_INK, F_BOLD, middle_left, 140);
    uint32_t t = v.obs ? v.obs : v.lastSeen;
    bool old = nowEpoch() && t && nowEpoch() - t > 3 * 3600;
    txt(231, y + 9, sensAge(t) + (v.viaRadio ? "  Funk" : ""), old ? COL_AMBER : COL_DIM, F_SMALL, middle_right);
    canvas.setFont(&fonts::FreeSansBold12pt7b);
    String tv = isnan(v.temp) ? String("--") : String(v.temp, 1);
    canvas.setTextDatum(middle_left); canvas.setTextColor(COL_GREEN); canvas.drawString(tv.c_str(), 10, y + 31);
    int tw = canvas.textWidth(tv.c_str());
    canvas.drawCircle(13 + tw, y + 24, 2, COL_GREEN);
    canvas.setTextDatum(top_left);
    String l2 = "";
    if (!isnan(v.hum)) l2 += String(v.hum, 0) + " %   ";
    if (!isnan(v.probe)) l2 += "Fühler " + String(v.probe, 1) + "   ";
    if (!isnan(v.lux)) l2 += String(v.lux, 0) + " lx   ";
    txt(24 + tw, y + 26, l2, COL_SOFT, F_SMALL, middle_left, 200 - tw);
    if (!isnan(v.bat)) txt(231, y + 38, String(v.bat, 2) + " V", v.bat < 2.7f ? COL_ROSE : COL_DIM, F_SMALL, middle_right);
  }
  if (!showToast()) {
    if (sensWaitUntil) txt(120, FOOT_Y + 6, "frage per Funk ...", COL_CYAN, F_SMALL, middle_center);
    else { int x = keycap(3, "; .", "wählen"); x = keycap(x, "Enter", "Verlauf"); x = keycap(x, "f", "Funk"); keycap(x, "w", "WLAN"); }
  }
}

int fetchCells(double lat, double lon) {
  if (!fsOk) return -2;
  uint32_t ts = nowEpoch();
  String msg = String("paul-cells-v1|") + me.idHex + "|" + String(ts);
  uint8_t sig[64];
  pc::sign(me, (const uint8_t *)msg.c_str(), msg.length(), sig);
  char sigB64[96];
  pc::b64encode(sig, 64, sigB64);
  progress("Karte laden ...");
  char url[160];
  snprintf(url, sizeof(url), "%s?lat=%.3f&lon=%.3f&km=%d", CELLS_URL, lat, lon, CELLS_KM);
  WiFiClientSecure client;
  client.setInsecure();
  HTTPClient http;
  http.setTimeout(20000);
  Serial.printf("CELLS start heap %u/%u\n", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  if (!http.begin(client, url)) { Serial.println("CELLS begin fehlgeschlagen"); return -1; }
  http.addHeader("X-Paul-Mapper", String(me.idHex));
  http.addHeader("X-Paul-Ts", String(ts));
  http.addHeader("X-Paul-Sig", String(sigB64));
  int code = http.GET(), res = code > 0 ? -code : -1;
  if (code == 200) {
    File f = LittleFS.open("/cells.tmp", "w");
    int got = f ? http.writeToStream(&f) : -1;
    if (f) f.close();
    if (got > 0 && loadCellsFrom("/cells.tmp")) {
      LittleFS.remove(CELLS_FILE); LittleFS.rename("/cells.tmp", CELLS_FILE); res = cellN;
    } else {
      LittleFS.remove("/cells.tmp");
      if (!loadCellsFrom(CELLS_FILE)) cellN = 0;
      res = -2;
    }
    Serial.printf("CELLS code %d bytes %d -> %d\n", code, got, res);
  } else Serial.printf("CELLS HTTP %d (%s) heap %u/%u\n", code, http.errorToString(code).c_str(),
                       (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  http.end();
  client.stop();
  return res;
}

void syncContacts() {
  if (!wifiConnect()) return;
  if (!clockValid) {                       // ohne GPS: Zeit per NTP
    progress("Uhrzeit holen ...");
    configTime(0, 0, "pool.ntp.org", "time.google.com");
    for (int i = 0; i < 40 && !clockValid; i++) {
      time_t t = time(nullptr);
      if (t > 1700000000) setClock((uint32_t)t, "NTP"); else delay(250);
    }
  }
  if (!clockValid) { wifiOff(); setStatus("Keine Uhrzeit - Laden abgebrochen"); return; }
  uint32_t ts = nowEpoch();
  String msg = String("paul-contacts-v1|") + me.idHex + "|" + String(ts);
  uint8_t sig[64];
  pc::sign(me, (const uint8_t *)msg.c_str(), msg.length(), sig);
  char sigB64[96];
  pc::b64encode(sig, 64, sigB64);
  progress("Gateways laden ...");
  int code = -1, n = 0;
  {   // 0.6.8: eigener Block - Verbindung ist zu, bevor der Hex-Abruf die nächste aufbaut (zwei TLS passen nicht in den RAM)
  WiFiClientSecure client;
  client.setInsecure();   // Node-IDs = Hash der Keys: bestehende Gateways lassen sich nicht unterschieben
  HTTPClient http;
  http.setTimeout(15000);
  if (http.begin(client, CONTACTS_URL)) {
    http.addHeader("X-Paul-Mapper", String(me.idHex));
    http.addHeader("X-Paul-Ts", String(ts));
    http.addHeader("X-Paul-Sig", String(sigB64));
    code = http.GET();
    if (code == 200) {
      String body = http.getString();
      deferSave = true;
      int st = 0;
      while (st < (int)body.length()) {
        int e = body.indexOf('\n', st);
        if (e < 0) e = body.length();
        if (importContactLine(body.substring(st, e))) n++;
        st = e + 1;
      }
      deferSave = false;
      if (!saveContacts()) n = -n;
    }
    http.end();
  }
  client.stop();
  }
  double la, lo;
  int cres = code == 200 && mapLoadCenter(la, lo) ? fetchCells(la, lo) : -9;   // -9 = keine Position
  if (cres == -1) { delay(800); cres = fetchCells(la, lo); }                   // einmal nachfassen
  int sres = code == 200 ? fetchSensors() : -9;                                // 0.7.2: eigene Sensoren
  bool upd = code == 200 && fetchManifest();
  wifiOff();
  String hx = cres >= 0 ? String(", " + String(cres) + " Hexe") : cres == -9 ? String(", Karte: Position fehlt")
                                                                             : cres == -1 ? String(", Karte: keine Verbindung")
                                                                             : cres == -2 ? String(", Karte: Datei ungültig")
                                                                             : String(", Karte: HTTP " + String(-cres));
  if (sres > 0) hx += ", " + String(sres) + " Sensor" + (sres > 1 ? "en" : "");
  if (upd) setStatus(String(n) + " Gateways" + hx + " - Update " + updVersion + " da");
  else if (code == 200 && n >= 0) setStatus(String(n) + " Gateways" + hx);
  else if (code == 200) setStatus(String(-n) + " geladen, SPEICHERN FEHLGESCHLAGEN");
  else setStatus("Laden fehlgeschlagen (HTTP " + String(code) + ")");
  Serial.printf("CONTACTS code %d, %d importiert\n", code, n);
}

// ------------------------------------------------------------------ Akku
// Kein Ladechip-Status: Prozent aus der Ruhespannungskurve (Li-Ion), geglättet.
// Beim Laden liegt die Klemmenspannung durch den Ladestrom ~0,1 V höher -> wird abgezogen,
// sonst springt die Anzeige beim Einstecken (z. B. 30 % -> 44 %).
float vFilt = 0; uint32_t lastBatMs = 0; bool extPower = false;

int batteryPercent() {
  if (!vFilt || millis() - lastBatMs > 2000) {
    lastBatMs = millis();
    int mv = M5.Power.getBatteryVoltage();
    if (mv > 2500) vFilt = vFilt ? vFilt * 0.85f + mv * 0.15f : mv;
  }
  float v = vFilt - (extPower ? 110 : 0);
  static const int16_t mvT[] = {4180, 4100, 4000, 3920, 3850, 3800, 3760, 3720, 3680, 3620, 3500, 3300};
  static const uint8_t pT[] = {100, 90, 80, 70, 60, 50, 40, 30, 20, 10, 5, 0};
  if (v >= mvT[0]) return 100;
  for (int i = 1; i < 12; i++)
    if (v >= mvT[i]) return pT[i] + (int)((v - mvT[i]) * (pT[i - 1] - pT[i]) / (mvT[i - 1] - mvT[i]));
  return 0;
}

// ------------------------------------------------------------------ Firmware-Update per WLAN
// Manifest (JSON) unter OTA_MANIFEST_URL: {"version","url","size","sha256","sig"}.
// sig = Base64(Ed25519(Release-Key, "paul-handheld-fw-v1|<version>|<size>|<sha256hex>")).
// Nur Firmware mit gültiger Signatur des eingebauten Release-Keys wird installiert.

String jsonField(const String &body, const char *key) {
  String k = String("\"") + key + "\"";
  int i = body.indexOf(k);
  if (i < 0) return "";
  i = body.indexOf(':', i + k.length());
  if (i < 0) return "";
  i++;
  while (i < (int)body.length() && (body[i] == ' ' || body[i] == '\t')) i++;
  if (i < (int)body.length() && body[i] == '"') {
    int e = body.indexOf('"', i + 1);
    return e > i ? body.substring(i + 1, e) : String("");
  }
  int e = i;
  while (e < (int)body.length() && body[e] != ',' && body[e] != '}' && body[e] != ' ' && body[e] != '\n') e++;
  return body.substring(i, e);
}

long versionNum(const String &v) {   // "0.4.2" -> 4002
  long a = 0, b = 0, c = 0;
  sscanf(v.c_str(), "%ld.%ld.%ld", &a, &b, &c);
  return a * 1000000L + b * 1000L + c;
}

String releaseFingerprint() {   // erste 8 Byte SHA-256 des Release-Keys, zum Abgleich mit dem Server
  uint8_t pub[32], h[32]; char hex[17];
  if (!strlen(OTA_RELEASE_PUBKEY) || pc::b64decode(OTA_RELEASE_PUBKEY, pub, 32) != 32) return "-";
  pc::sha256(pub, 32, h); pc::toHex(h, 8, hex);
  return String(hex);
}

bool releaseKey(uint8_t pub[32]) {
  const char *k = OTA_RELEASE_PUBKEY;
  return strlen(k) && pc::b64decode(k, pub, 32) == 32;
}

// Manifest holen (WLAN muss verbunden sein). true = neuere, gültig signierte Version da.
bool fetchManifest() {
  updAvailable = false;
  uint8_t pub[32];
  if (!releaseKey(pub)) return false;
  WiFiClientSecure client; client.setInsecure();   // Echtheit sichert die Signatur, nicht TLS
  HTTPClient http; http.setTimeout(15000);
  if (!http.begin(client, OTA_MANIFEST_URL)) return false;
  int code = http.GET();
  String body = code == 200 ? http.getString() : String("");
  http.end();
  if (code != 200) { Serial.printf("OTA manifest HTTP %d\n", code); return false; }
  updVersion = jsonField(body, "version"); updUrl = jsonField(body, "url");
  updSha = jsonField(body, "sha256"); updSha.toLowerCase();
  updSize = (uint32_t)jsonField(body, "size").toInt(); updSig = jsonField(body, "sig");
  String mpk = jsonField(body, "pubkey");                 // nur Diagnose, vertraut wird dem eingebauten Key
  if (mpk.length() && mpk != String(OTA_RELEASE_PUBKEY)) {
    setStatus("Release-Key passt nicht zur Firmware - USB-Update noetig");
    Serial.printf("OTA pubkey mismatch: manifest %s\n", mpk.c_str());
    return false;
  }
  String msg = "paul-handheld-fw-v1|" + updVersion + "|" + String(updSize) + "|" + updSha;
  uint8_t sig[64];
  bool sigOk = pc::b64decode(updSig.c_str(), sig, 64) == 64 && pc::verify(pub, (const uint8_t *)msg.c_str(), msg.length(), sig);
  long cur = versionNum(String(FW_VERSION).substring(14));
  Serial.printf("OTA manifest %s size %u sig %d (aktuell %s)\n", updVersion.c_str(), updSize, sigOk, FW_VERSION);
  if (!sigOk) { setStatus("Update-Signatur ungueltig - ignoriert"); return false; }
  updAvailable = versionNum(updVersion) > cur && updSize > 100000 && updSha.length() == 64 && updUrl.startsWith("https://");
  return updAvailable;
}

// Herunterladen, SHA-256 prüfen, installieren, neu starten
void installUpdate() {
  if (!updAvailable) return;
  splash(0, ("Update " + updVersion + " laden ...").c_str());
  WiFiClientSecure client; client.setInsecure();
  HTTPClient http; http.setTimeout(20000);
  if (!http.begin(client, updUrl)) { setStatus("Update: Download fehlgeschlagen"); return; }
  int code = http.GET();
  int len = http.getSize();
  if (code != 200 || len != (int)updSize) { http.end(); setStatus("Update: HTTP " + String(code)); return; }
  if (!Update.begin(updSize)) { http.end(); setStatus("Update: kein Platz"); return; }
  WiFiClient *st = http.getStreamPtr();
  SHA256 sha; sha.reset();
  uint8_t buf[1024];
  uint32_t got = 0, lastData = millis();
  int lastPct = -1;
  while (got < updSize && millis() - lastData < 15000) {
    size_t avail = st->available();
    if (!avail) { delay(5); continue; }
    int n = st->readBytes(buf, min(avail, sizeof(buf)));
    if (n <= 0) continue;
    sha.update(buf, n);
    if (Update.write(buf, n) != (size_t)n) break;
    got += n; lastData = millis();
    int pct = (int)(100ULL * got / updSize);
    if (pct != lastPct && pct % 2 == 0) { lastPct = pct; splash(pct, ("Update " + updVersion + "  " + String(pct) + " %").c_str()); }
  }
  http.end();
  uint8_t h[32]; char hex[65];
  sha.finalize(h, 32); pc::toHex(h, 32, hex);
  if (got != updSize || updSha != String(hex)) {
    Update.abort();
    Serial.printf("OTA abort got %u/%u sha %s\n", got, updSize, hex);
    setStatus("Update abgebrochen (Pruefsumme)");
    wifiOff(); screen = S_SETTINGS; return;
  }
  if (!Update.end(true)) { setStatus("Update fehlgeschlagen"); wifiOff(); return; }
  splash(100, ("Update " + updVersion + " installiert - Neustart").c_str());
  delay(1500);
  ESP.restart();
}

void checkUpdate() {
  if (!strlen(OTA_RELEASE_PUBKEY)) { setStatus("Update per WLAN in dieser Version nicht aktiv"); return; }
  if (!wifiConnect()) return;
  progress("Suche Update ...");
  if (fetchManifest()) { setStatus("Installiere " + updVersion + " ..."); installUpdate(); }
  else if (!status.startsWith("Update-Signatur")) setStatus(String("Aktuell: ") + String(FW_VERSION).substring(14));
  wifiOff();
}

// ------------------------------------------------------------------ Grundkarte per WLAN auf die SD (0.6.1)
// Liste https://paulnetwork.io/handheld/maps/maps.json; jede Karte mit dem Release-Key signiert:
// "paul-handheld-map-v1|<datei>|<größe>|<sha256>". Download nach /paul/map/<datei>.tmp, SHA-256 prüfen,
// erst dann die alte Datei ersetzen und die Karten neu einlesen.
#define MAPS_URL "https://paulnetwork.io/handheld/maps/maps.json"
struct MapOffer { String name, file, url, sha; uint32_t size; bool sigOk; };
#define MAX_OFFERS 20
MapOffer offers[MAX_OFFERS];
int offerN = 0, offerSel = 0;
bool offersLoaded = false;

bool mapFileOk(const String &f) {
  if (f.length() < 6 || f.length() > 31 || !f.endsWith(".pmap")) return false;
  for (size_t i = 0; i < f.length() - 5; i++) { char c = f[i]; if (!isalnum((unsigned char)c) && c != '-' && c != '_') return false; }
  return true;
}

// installiert = Datei mit gleicher Größe vorhanden
bool offerInstalled(const MapOffer &o) {
  if (!sdOk) return false;
  File f = SD.open("/paul/map/" + o.file, FILE_READ);
  bool same = f && f.size() == o.size;
  if (f) f.close();
  return same;
}

bool fetchMapList() {
  offerN = 0; offersLoaded = false;
  uint8_t pub[32];
  if (!releaseKey(pub)) return false;
  WiFiClientSecure client; client.setInsecure();   // Echtheit sichert die Signatur
  HTTPClient http; http.setTimeout(15000);
  if (!http.begin(client, MAPS_URL)) return false;
  int code = http.GET();
  String body = code == 200 ? http.getString() : String("");
  http.end();
  if (code != 200) { setStatus("Kartenliste: HTTP " + String(code)); return false; }
  int i = body.indexOf("\"maps\"");
  while (i >= 0 && offerN < MAX_OFFERS) {
    int a = body.indexOf('{', i), b = a < 0 ? -1 : body.indexOf('}', a);
    if (a < 0 || b < 0) break;
    String obj = body.substring(a, b + 1);
    MapOffer &o = offers[offerN];
    o.name = jsonField(obj, "name"); o.file = jsonField(obj, "file"); o.url = jsonField(obj, "url");
    o.sha = jsonField(obj, "sha256"); o.sha.toLowerCase(); o.size = (uint32_t)jsonField(obj, "size").toInt();
    String sg = jsonField(obj, "sig");
    String msg = "paul-handheld-map-v1|" + o.file + "|" + String(o.size) + "|" + o.sha;
    uint8_t sig[64];
    o.sigOk = pc::b64decode(sg.c_str(), sig, 64) == 64 && pc::verify(pub, (const uint8_t *)msg.c_str(), msg.length(), sig);
    if (o.sigOk && mapFileOk(o.file) && o.sha.length() == 64 && o.size > 1000 && o.url.startsWith("https://")) offerN++;
    else Serial.printf("MAPS ignoriert %s sig %d\n", o.file.c_str(), o.sigOk);
    i = b + 1;
  }
  offersLoaded = true;
  if (offerSel >= offerN) offerSel = 0;
  return offerN > 0;
}

// offerSel == offerN = "Alle fehlenden" (nur bei mehreren Karten)
bool offerAll() { return offerN > 1 && offerSel >= offerN; }
int offersMissing() { int n = 0; for (int i = 0; i < offerN; i++) if (!offerInstalled(offers[i])) n++; return n; }
uint32_t offersMissingBytes() { uint32_t b = 0; for (int i = 0; i < offerN; i++) if (!offerInstalled(offers[i])) b += offers[i].size; return b; }
String offerLabel() { return offerAll() ? String("Alle") : offers[offerSel].name; }
String offerSize() {
  if (offerAll()) return String(offersMissing()) + " fehlen, " + String((offersMissingBytes() + 524288) >> 20) + " MB";
  return String((offers[offerSel].size + 524288) >> 20) + " MB";
}
bool offerSelInstalled() { return offerN && (offerAll() ? offersMissing() == 0 : offerInstalled(offers[offerSel])); }

// eine Karte laden (WLAN verbunden). Rückgabe true = installiert
bool downloadOffer(MapOffer &o, int idx, int count) {
  uint64_t freeB = SD.totalBytes() - SD.usedBytes();
  if (freeB < (uint64_t)o.size + 1000000) { setStatus("SD voll: " + String((uint32_t)(freeB >> 20)) + " MB frei"); return false; }
  String tmp = "/paul/map/" + o.file + ".tmp", dst = "/paul/map/" + o.file;
  SD.mkdir("/paul/map");
  String pre = count > 1 ? String(idx) + "/" + String(count) + " " : String("");
  splash(0, ("Karte " + pre + o.name + " laden ...").c_str());
  WiFiClientSecure client; client.setInsecure();
  HTTPClient http; http.setTimeout(20000);
  bool ok = false;
  uint32_t got = 0;
  if (http.begin(client, o.url)) {
    int code = http.GET();
    if (code == 200 && http.getSize() == (int)o.size) {
      File f = SD.open(tmp, FILE_WRITE);
      if (f) {
        WiFiClient *st = http.getStreamPtr();
        SHA256 sha; sha.reset();
        static uint8_t buf[4096];
        uint32_t lastData = millis(); int lastPct = -1;
        while (got < o.size && millis() - lastData < 20000) {
          size_t avail = st->available();
          if (!avail) { delay(2); continue; }
          int n = st->readBytes(buf, min(avail, sizeof(buf)));
          if (n <= 0) continue;
          sha.update(buf, n);
          if (f.write(buf, n) != (size_t)n) break;
          got += n; lastData = millis();
          int pct = (int)(100ULL * got / o.size);
          if (pct != lastPct) { lastPct = pct; splash(pct, (pre + o.name + "  " + String(pct) + " %  (" + String(got >> 20) + "/" + String(o.size >> 20) + " MB)").c_str()); }
        }
        f.close();
        uint8_t h[32]; char hex[65];
        sha.finalize(h, 32); pc::toHex(h, 32, hex);
        ok = got == o.size && o.sha == String(hex);
        Serial.printf("MAP download %s %u/%u sha %s ok %d\n", o.file.c_str(), got, o.size, hex, ok);
      }
    } else Serial.printf("MAP download HTTP %d size %d\n", code, http.getSize());
    http.end();
  }
  if (ok) { SD.remove(dst); ok = SD.rename(tmp, dst); }
  else SD.remove(tmp);
  return ok;
}

void mapListAction() {   // Setup -> Grundkarte -> Enter: erst Liste holen, dann gewählte Karte(n) laden
  if (!sdOk) { progress("Suche SD-Karte ..."); sdInit(); }
  if (!sdOk) { setStatus("Keine SD-Karte: " + sdInfo); return; }
  if (!strlen(OTA_RELEASE_PUBKEY)) { setStatus("Release-Key fehlt"); return; }
  if (!wifiConnect()) return;
  if (!offersLoaded || !offerN) {
    progress("Kartenliste laden ...");
    bool ok = fetchMapList();
    wifiOff();
    if (ok) setStatus(String(offerN) + " Karte" + (offerN > 1 ? "n" : "") + " - , / wählen, Enter = laden");
    else if (!status.startsWith("Kartenliste")) setStatus("Keine gültige Karte gefunden");
    return;
  }
  int done = 0, failed = 0;
  String last;
  if (offerAll()) {
    int todo = offersMissing(), k = 0;
    for (int i = 0; i < offerN; i++) {
      if (offerInstalled(offers[i])) continue;
      k++;
      if (downloadOffer(offers[i], k, todo)) done++; else { failed++; if (status.startsWith("SD voll")) break; }
      if (WiFi.status() != WL_CONNECTED && !wifiConnect()) break;   // Verbindung verloren: neu verbinden
    }
    last = String(done) + " Karten";
  } else {
    if (downloadOffer(offers[offerSel], 1, 1)) done++; else failed++;
    last = "Karte " + offers[offerSel].name;
  }
  wifiOff();
  scanMaps();
  mapLayerInvalidate();                        // Karte neu zeichnen
  if (status.startsWith("SD voll")) return;
  setStatus(failed ? last + ": " + String(failed) + " fehlgeschlagen - nochmal Enter" : last + " installiert");
}

// ------------------------------------------------------------------ Laden: Animation
// Erkennung: Ladechip meldet "laedt", oder USB-Datenverbindung, oder Akkuspannung steigt.
int16_t voltHist[6]; int voltN = 0; uint32_t lastVoltMs = 0;

bool chargingNow() {
  auto c = M5.Power.isCharging();
  if (c == m5::Power_Class::is_charging) return true;
  if (c == m5::Power_Class::is_discharging) return false;
  if ((bool)Serial) return true;                           // am Rechner eingesteckt
  if (millis() - lastVoltMs > 20000 || !lastVoltMs) {      // Spannungstrend (Netzteil ohne Daten)
    lastVoltMs = millis();
    if (voltN == 6) { memmove(voltHist, voltHist + 1, 5 * sizeof(int16_t)); voltN = 5; }
    voltHist[voltN++] = M5.Power.getBatteryVoltage();
  }
  if (voltN && voltHist[voltN - 1] >= 4250) return true;   // über Akku-Max: hängt am Netzteil
  return voltN >= 3 && voltHist[voltN - 1] - voltHist[0] >= 10;
}

void setScreen(bool on) {
  if (on == !screenOff) return;
  screenOff = !on;
  M5Cardputer.Display.setBrightness(on ? 90 : 0);
}

void enterChargeMode() {
  chargeMode = true; mapperOn = false;
  if (radioOk) radio.sleep();
  screen = S_CHARGE; chargeWakeMs = millis(); setScreen(true); dirty = true;
}

void leaveChargeMode() {
  chargeMode = false;
  if (radioOk) startRx();
  screen = S_HOME; setScreen(true); dirty = true;
  lockNow();
}

// Cardputer-Symbol mit Akkustand im "Display"
void drawHandheld(int x, int y, int pct, uint16_t fill) {
  canvas.fillRoundRect(x, y, 56, 70, 7, 0xC618);                // Gehäuse
  canvas.fillRoundRect(x + 6, y + 6, 44, 26, 3, COL_BG);         // Display
  int w = 40 * constrain(pct, 0, 100) / 100;
  canvas.fillRect(x + 8, y + 8, w, 22, fill);                     // Ladestand
  for (int r = 0; r < 3; r++) for (int c = 0; c < 6; c++)        // Tastatur
    canvas.fillRoundRect(x + 6 + c * 7, y + 38 + r * 9, 5, 6, 1, 0x4208);
  canvas.fillRect(x + 22, y - 10, 3, 10, 0x8410);                 // Antenne
  canvas.fillCircle(x + 23, y - 11, 2, COL_GREEN);
}

void drawCharge() {
  canvas.fillScreen(COL_BG);
  uint32_t t = millis();
  int pct = batteryPercent();
  bool full = pct >= 98;
  // Funkmast links
  int mx = 40, my = 52;
  uint16_t c = COL_SOFT;
  canvas.drawLine(mx, my, mx - 14, my + 50, c); canvas.drawLine(mx, my, mx + 14, my + 50, c);
  for (int k = 1; k <= 3; k++) { int yy = my + k * 12, ww = 14 * k * 12 / 50; canvas.drawLine(mx - ww, yy, mx + ww, yy, c); }
  canvas.drawLine(mx - 4, my + 12, mx + 8, my + 36, c); canvas.drawLine(mx + 4, my + 12, mx - 8, my + 36, c);
  canvas.fillCircle(mx, my - 3, 4, COL_GREEN);
  // Funkwellen wandern vom Mast zum Handheld
  if (!full) {
    for (int k = 0; k < 4; k++) {
      int r = (int)((t / 35 + k * 30) % 120) + 8;
      if (r > 128) continue;
      uint16_t col = r < 50 ? COL_GREEN : r < 90 ? 0x1C66 : 0x1104;
      canvas.drawArc(mx, my - 3, r, r - 3, 340, 359, col);
      canvas.drawArc(mx, my - 3, r, r - 3, 0, 20, col);
    }
  }
  // Handheld rechts, "Display" füllt sich mit dem Akkustand; beim Laden pulsiert der Rand
  bool pulse = !full && (t / 1000) % 2;
  drawHandheld(168, 36, pct, full ? COL_GREEN : (pulse ? COL_GREEN : 0x2D07));
  txt(120, 12, chargeMode ? (full ? "Lademodus - voll" : "Lademodus") : (full ? "Voll geladen" : "Lädt ..."),
      full ? COL_GREEN : COL_INK, F_BOLD, middle_center);
  txt(196, 120, String(pct) + " %", COL_INK, F_BOLD, middle_center);
  int mv = M5.Power.getBatteryVoltage();
  txt(96, 112, String(mv / 1000.0f, 2) + " V" + (chargeMode ? "  - Funk aus" : ""), COL_DIM, F_SMALL, middle_center);
  txt(96, 124, chargeMode ? "Esc = Lademodus beenden" : "Taste = zurück", COL_DIM, F_SMALL, middle_center);
  canvas.pushSprite(0, 0);
}

// ------------------------------------------------------------------ Karte: Anzeige (0.5.8 / 0.6.0)
// Kartenbereich y 18..120. Feste Teile (Grundkarte von der SD, Hexe) werden in eine eigene Ebene
// (240x103, ~49 KB) gezeichnet und nur neu berechnet, wenn sich Mitte, Zoom oder Daten ändern.
// Spur, Gateways und eigene Position kommen jedes Bild obendrauf.
#define MAP_Y0 0                // 0.6.5: Karte ohne Kopfzeile
#define MAP_Y1 135               // 0.7.0: auch ohne Fußzeile (Tasten unter h)
#define MAP_H (MAP_Y1 - MAP_Y0)
#define MAP_CX 120
#define MAP_CY 67
uint32_t mapHintUntil = 0;
#define COL_LINK 0xFEA0               // gelb: Verbindung Sendeort -> antwortendes Gateway      // kurzer Hinweis "h = Hilfe"
M5Canvas mapLayer(&M5Cardputer.Display);
bool mapLayerOk = false;

// Füllung = Linienfarbe gedimmt auf ~35 % über dem Hintergrund (kein Alpha auf dem Display)
static const uint16_t CELL_FILL[4] = {0x3904, 0x59A3, 0x5245, 0x1246};   // Funkloch, schwach, mittel, gut
static const uint16_t CELL_EDGE[4] = {0x6A08, 0xFC67, COL_AMBER, COL_GREEN};   // Funkloch: gedämpftes Rosa
#define COL_TRAIL_OK   COL_MINT
#define COL_TRAIL_NO   0x8C71          // grau
#define COL_TRAIL_UNK  0x4A69          // dunkelgrau: hat nicht nach Antworten gefragt
// Grundkarte (dunkel, damit Hexe und Spur vorne bleiben)
#define COL_M_RESID  0x10A2
#define COL_M_FOREST 0x0943
#define COL_M_WATER  0x098A
#define COL_M_WLINE  0x2B9B
static const uint16_t ROAD_COL[8] = {0, 0xC618, 0xA514, 0x8C51, 0x738E, 0x5AEB, 0x3A07, 0x6B6D};   // Art 1..7

// Grad -> Pixel (gleichabstandsnah um die Kartenmitte, für ein paar km genau genug); oy = Bildzeile der Mitte
struct MapProj {
  double lat0, lon0; float kx, ky; int oy = MAP_CY;
  void set(double la, double lo, float mpp) {
    lat0 = la; lon0 = lo; ky = 111132.0f / mpp; kx = 111320.0f * cosf((float)(la * DEG_TO_RAD)) / mpp;
  }
  int x(double lo) const { return MAP_CX + (int)lroundf((float)(lo - lon0) * kx); }
  int y(double la) const { return oy - (int)lroundf((float)(la - lat0) * ky); }
};

bool stripMode = false;                          // 0.7.1: Streifen-Zeichnen (ohne Ortsnamen)
int rx0 = 0, ry0 = 0, rx1 = 240, ry1 = MAP_H;    // Zeichenbereich der Grundkarte

// Folgen: neu zentrieren erst, wenn die eigene Position aus dem mittleren Bereich läuft (spart Neuzeichnen)
bool mapHaveCenter() {
  if (mapFollow && gps.location.isValid()) {
    double la = gps.location.lat(), lo = gps.location.lng();
    if (isnan(mapCLat)) { mapCLat = la; mapCLon = lo; return true; }
    float mpp = ZOOM_MPP[mapZoom];
    float dx = (float)(lo - mapCLon) * 111320.0f * cosf((float)(la * DEG_TO_RAD)) / mpp, dy = (float)(la - mapCLat) * 111132.0f / mpp;
    // nicht im Antwortfenster neu zentrieren: Neuzeichnen liest die SD und könnte Antworten verpassen
    if ((fabsf(dx) > 60 || fabsf(dy) > 28) && !ackWindowUntil) { mapCLat = la; mapCLon = lo; }
    return true;
  }
  if (!isnan(mapCLat)) return true;
  if (gps.location.isValid()) { mapCLat = gps.location.lat(); mapCLon = gps.location.lng(); return true; }
  if (TrailPt *t = trailLast()) { mapCLat = t->lat / 1e6; mapCLon = t->lon / 1e6; return true; }
  if (cellN) { mapCLat = cellsLat / 1e6; mapCLon = cellsLon / 1e6; return true; }
  return false;
}

// ---- Polygon füllen (gerade/ungerade, mehrere Ringe), optional als Raster (jedes 2. Pixel)
#define MAP_MAXPTS 2000
static int16_t mpX[MAP_MAXPTS], mpY[MAP_MAXPTS];
static uint16_t mpRing[256];   // Startindex je Ring, mpRing[n] = Ende

void fillRings(M5Canvas &g, int nRings, uint16_t col, bool pattern) {
  int total = mpRing[nRings];
  if (total < 3) return;
  int y0 = 32767, y1 = -32768;
  for (int i = 0; i < total; i++) { y0 = min(y0, (int)mpY[i]); y1 = max(y1, (int)mpY[i]); }
  y0 = max(y0, 0); y1 = min(y1, MAP_H - 1);
  static int16_t xs[128];
  for (int y = y0; y <= y1; y++) {
    int n = 0;
    for (int r = 0; r < nRings; r++) {
      int s = mpRing[r], e = mpRing[r + 1];
      for (int i = s; i < e; i++) {
        int j = i + 1 < e ? i + 1 : s;
        int ya = mpY[i], yb = mpY[j];
        if ((ya <= y) == (yb <= y)) continue;
        if (n < 128) xs[n++] = (int16_t)(mpX[i] + (int32_t)(y - ya) * (mpX[j] - mpX[i]) / (yb - ya));
      }
    }
    for (int a = 1; a < n; a++) { int16_t v = xs[a]; int b = a - 1; while (b >= 0 && xs[b] > v) { xs[b + 1] = xs[b]; b--; } xs[b + 1] = v; }
    for (int k = 0; k + 1 < n; k += 2) {
      int xa = max((int)xs[k], 0), xb = min((int)xs[k + 1], 239);
      if (xa > xb) continue;
      if (!pattern) g.drawFastHLine(xa, y, xb - xa + 1, col);
      else for (int x = xa + ((xa + y) & 1); x <= xb; x += 2) g.drawPixel(x, y, col);
    }
  }
}

void drawHexCell(M5Canvas &g, const MapProj &p, const Cell &c, bool pattern) {
  double la = c.lat / 1e6, lo = c.lon / 1e6;
  int cx = p.x(lo), cy = p.y(la);
  int rad = (int)(0.0045f * p.ky) + 1;                     // ~500 m Hex-Radius in Pixeln
  if (cx < -rad || cx > 240 + rad || cy < -rad || cy > MAP_H + rad) return;
  uint8_t k = c.cls & 3;
  if (rad <= 3) { if (k) g.fillRect(cx - 1, cy - 1, 3, 3, CELL_EDGE[k]); else g.drawPixel(cx, cy, CELL_EDGE[0]); return; }
  for (int i = 0; i < 6; i++) { mpX[i] = p.x(lo + c.v[2 * i + 1] / 1e5); mpY[i] = p.y(la + c.v[2 * i] / 1e5); }
  mpRing[0] = 0; mpRing[1] = 6;
  if (k) fillRings(g, 1, CELL_FILL[k], pattern);   // Funklöcher nur umrandet
  for (int i = 0; i < 6; i++) g.drawLine(mpX[i], mpY[i], mpX[(i + 1) % 6], mpY[(i + 1) % 6], CELL_EDGE[k]);
}

// ---- Grundkarte von der SD-Karte (/paul/map/*.pmap, aus OpenStreetMap erzeugt)
struct PmapLevel { int32_t dlat, dlon; uint32_t idxOff, idxN; };
struct Pmap { char path[64]; int32_t bb[4]; PmapLevel lv[3]; uint8_t nlev; char name[16]; };   // 0.7.0: Ebene 2 = Fern-Ebene
#define MAX_PMAPS 20             // 0.6.5: alle Bundesländer
Pmap pmaps[MAX_PMAPS];
int pmapN = 0;

#ifdef HOST_RENDER
#include <stdio.h>
struct MapFile { FILE *f = nullptr; bool open(const char *p) { f = fopen(p, "rb"); return f; } void close() { if (f) fclose(f); f = nullptr; }
  bool readAt(uint32_t off, void *b, size_t n) { return f && !fseek(f, off, SEEK_SET) && fread(b, 1, n, f) == n; } };
#else
struct MapFile { File f; bool open(const char *p) { f = SD.open(p, FILE_READ); return (bool)f; } void close() { if (f) f.close(); }
  bool readAt(uint32_t off, void *b, size_t n) { return f && f.seek(off) && f.read((uint8_t *)b, n) == n; } };
#endif

bool pmapAdd(const char *path) {
  if (pmapN >= MAX_PMAPS) return false;
  MapFile mf; if (!mf.open(path)) return false;
  uint8_t h[92];
  bool ok = mf.readAt(0, h, 76) && !memcmp(h, "PMAP", 4) && h[4] == 1 && (h[5] == 2 || h[5] == 3);
  if (ok && h[5] == 3) ok = mf.readAt(76, h + 76, 16);
  mf.close();
  if (!ok) return false;
  Pmap &m = pmaps[pmapN];
  strncpy(m.path, path, sizeof(m.path) - 1); m.path[sizeof(m.path) - 1] = 0;
  for (int i = 0; i < 4; i++) m.bb[i] = rdI32(h + 12 + 4 * i);
  memcpy(m.name, h + 28, 16); m.name[15] = 0;
  m.nlev = h[5];
  for (int l = 0; l < m.nlev; l++) {
    const uint8_t *q = h + 44 + 16 * l;
    m.lv[l].dlat = rdI32(q); m.lv[l].dlon = rdI32(q + 4); m.lv[l].idxOff = (uint32_t)rdI32(q + 8); m.lv[l].idxN = (uint32_t)rdI32(q + 12);
  }
  pmapN++;
  return true;
}

void scanMaps() {
  pmapN = 0;
#ifndef HOST_RENDER
  if (!sdOk) return;
  SD.mkdir("/paul/map");
  File dir = SD.open("/paul/map");
  if (!dir) return;
  for (File f = dir.openNextFile(); f && pmapN < MAX_PMAPS; f = dir.openNextFile()) {
    String n = String("/paul/map/") + f.name();
    if (n.startsWith("/paul/map//")) n = String(f.name());   // ältere Cores liefern den vollen Pfad
    bool isMap = !f.isDirectory() && n.endsWith(".pmap");
    f.close();
    if (isMap) pmapAdd(n.c_str());
  }
  dir.close();
  Serial.printf("MAPS %d Grundkarten auf SD\n", pmapN);
#endif
}

// Kachel (row, col) im Index suchen (sortiert nach row, col): Offset + Länge
bool pmapFind(MapFile &mf, const PmapLevel &lv, int32_t row, int32_t col, uint32_t &off, uint32_t &len) {
  int32_t lo = 0, hi = (int32_t)lv.idxN - 1;
  uint8_t e[16];
  while (lo <= hi) {
    int32_t mid = (lo + hi) / 2;
    if (!mf.readAt(lv.idxOff + 16 * (uint32_t)mid, e, 16)) return false;
    int32_t r = rdI32(e), c = rdI32(e + 4);
    if (r == row && c == col) { off = (uint32_t)rdI32(e + 8); len = (uint32_t)rdI32(e + 12); return len > 0; }
    if (r < row || (r == row && c < col)) lo = mid + 1; else hi = mid - 1;
  }
  return false;
}

// gepufferter Leser über eine Kachel
static uint8_t tileBuf[4096];
// 0.7.1: wo in einer Kachel die Linien beginnen (aus Durchgang 0) -> Durchgang 1 überspringt die Flächen
#define LINE_AT_N 48
uint32_t lineAtOff[LINE_AT_N], lineAtPos[LINE_AT_N]; uint8_t lineAtMap[LINE_AT_N]; int lineAtN = 0, curMap = 0;

struct TileRd {
  MapFile *mf; uint32_t pos, end, bufAt = 0; uint16_t bufN = 0; uint8_t *buf = tileBuf;   // 0.7.1: 4 KB, statisch
  bool more() const { return pos < end; }
  int u8() {
    if (pos >= end) return -1;
    if (pos < bufAt || pos >= bufAt + bufN) {
      bufAt = pos; bufN = (uint16_t)min((uint32_t)sizeof(tileBuf), end - pos);
      if (!mf->readAt(bufAt, buf, bufN)) { pos = end; return -1; }
    }
    return buf[pos++ - bufAt];
  }
  uint32_t var() { uint32_t v = 0; for (int s = 0; s < 35; s += 7) { int b = u8(); if (b < 0) return 0; v |= (uint32_t)(b & 0x7F) << s; if (!(b & 0x80)) break; } return v; }
};

struct MapLabel { int16_t x, y; uint8_t cls; char name[24]; };
#define MAX_LABELS 32
MapLabel mapLabels[MAX_LABELS];
int mapLabelN = 0;

// Punkte einer Folge lesen und gleich in Ebenen-Pixel umrechnen
int readPts(TileRd &rd, int start, float ax, float bx, float ay, float by) {
  uint32_t n = rd.var();
  int32_t x = 0, y = 0;
  int k = start;
  for (uint32_t i = 0; i < n; i++) {
    if (i == 0) { x = (int32_t)rd.var(); y = (int32_t)rd.var(); }
    else { uint32_t a = rd.var(), b = rd.var(); x += (int32_t)((a >> 1) ^ -(int32_t)(a & 1)); y += (int32_t)((b >> 1) ^ -(int32_t)(b & 1)); }
    if (k < MAP_MAXPTS) {
      float px = ax + bx * x, py = ay + by * y;
      mpX[k] = (int16_t)constrain(px, -30000.0f, 30000.0f); mpY[k] = (int16_t)constrain(py, -30000.0f, 30000.0f); k++;
    }
  }
  return k;
}

// pass 0: nur Flächen (stehen vorne in der Kachel), pass 1: Linien + Orte
void drawTile(M5Canvas &g, MapFile &mf, uint32_t off, uint32_t len, int32_t row, int32_t col, const PmapLevel &lv,
              const MapProj &p, int pass, float mpp) {
  double lat0 = row * (lv.dlat / 1e6), lon0 = col * (lv.dlon / 1e6);
  float ax = (float)p.x(lon0), ay = (float)p.y(lat0);
  float bx = (float)(lv.dlon / 1e6 / 65535.0) * p.kx, by = -(float)(lv.dlat / 1e6 / 65535.0) * p.ky;
  TileRd rd; rd.mf = &mf; rd.pos = off; rd.end = off + len;
  if (pass == 1)
    for (int i = 0; i < lineAtN; i++) if (lineAtOff[i] == off && lineAtMap[i] == curMap) { rd.pos = lineAtPos[i]; break; }
  while (rd.more()) {
    uint32_t at = rd.pos;
    int kind = rd.u8();
    if (kind < 0) break;
    if (pass == 0 && !(kind >= 20 && kind <= 22)) {         // Flächen vorbei: Stelle merken, Rest im Durchgang 1
      if (lineAtN < LINE_AT_N) { lineAtOff[lineAtN] = off; lineAtPos[lineAtN] = at; lineAtMap[lineAtN] = curMap; lineAtN++; }
      return;
    }
    if (kind >= 20 && kind <= 22) {
      int rings = rd.u8(), k = 0, nr = 0;
      for (int r = 0; r < rings; r++) { if (nr < 255) mpRing[nr++] = k; k = readPts(rd, k, ax, bx, ay, by); }
      mpRing[nr] = k;
      if (pass == 0) fillRings(g, nr, kind == 20 ? COL_M_WATER : kind == 21 ? COL_M_FOREST : COL_M_RESID, false);
    } else if (kind >= 1 && kind <= 9) {
      if (pass == 0) return;                                  // Flächen sind vorbei
      int n = readPts(rd, 0, ax, bx, ay, by);
      bool show = !((kind == 6 || kind == 9) && mpp > 10) && !(kind == 5 && mpp > 40);
      if (!show) continue;
      uint16_t c = kind >= 8 ? COL_M_WLINE : ROAD_COL[kind];
      // Strichbreite: nah dran breiter (1-2 m/px: Straßen 3 px, bis 5 m/px 2 px)
      int wdt = (kind <= 2 && mpp <= 20) || (kind == 8 && mpp <= 10) ? 2 : 1;
      if (kind <= 5 || kind == 8) { if (mpp <= 2) wdt = 3; else if (mpp <= 5) wdt = max(wdt, 2); }
      for (int i = 1; i < n; i++)
        for (int o = 0; o < wdt; o++) {
          int d = o - wdt / 2;
          bool steep = abs(mpY[i] - mpY[i - 1]) > abs(mpX[i] - mpX[i - 1]);   // quer zur Linie versetzen
          if (steep) g.drawLine(mpX[i - 1] + d, mpY[i - 1], mpX[i] + d, mpY[i], c);
          else g.drawLine(mpX[i - 1], mpY[i - 1] + d, mpX[i], mpY[i] + d, c);
        }
    } else if (kind == 30) {
      int cls = rd.u8(); uint32_t x = rd.u8() | rd.u8() << 8, y = rd.u8() | rd.u8() << 8; int nl = rd.u8();
      char nm[41]; int i = 0;
      for (int j = 0; j < nl; j++) { int b = rd.u8(); if (i < 40) nm[i++] = (char)b; }
      nm[i] = 0;
      if (pass == 1 && !stripMode && mapLabelN < MAX_LABELS) {
        int maxCls = mpp <= 10 ? 4 : mpp <= 40 ? 3 : mpp <= 160 ? 2 : mpp <= 640 ? 1 : 0;
        if (cls > maxCls) continue;
        MapLabel &L = mapLabels[mapLabelN++];
        L.x = (int16_t)(ax + bx * x); L.y = (int16_t)(ay + by * y); L.cls = cls;
        strncpy(L.name, nm, sizeof(L.name) - 1); L.name[sizeof(L.name) - 1] = 0;
      }
    } else break;                                              // unbekannt: Rest der Kachel überspringen
  }
}

bool drawBasemap(M5Canvas &g, const MapProj &p, int pass) {
  float mpp = ZOOM_MPP[mapZoom];
  int want = mpp <= 40 ? 0 : mpp <= 320 ? 1 : 2;
  // 0.7.1: nur der Bereich rx0..rx1 / ry0..ry1 (beim Verschieben nur der neue Streifen), 5 px Rand
  double w = p.lon0 + (rx0 - MAP_CX - 5) / (double)p.kx, e = p.lon0 + (rx1 - MAP_CX + 5) / (double)p.kx;
  double n = p.lat0 + (p.oy - ry0 + 5) / (double)p.ky, s = p.lat0 + (p.oy - ry1 - 5) / (double)p.ky;
  bool any = false;
  if (pass == 0) lineAtN = 0;
  for (int m = 0; m < pmapN; m++) {
    const Pmap &pm = pmaps[m]; curMap = m;
    if (n * 1e6 < pm.bb[0] || s * 1e6 > pm.bb[2] || e * 1e6 < pm.bb[1] || w * 1e6 > pm.bb[3]) continue;
    const PmapLevel &lv = pm.lv[min(want, pm.nlev - 1)];        // alte Dateien (2 Ebenen): Übersicht
    double dl = lv.dlat / 1e6, dn = lv.dlon / 1e6;
    // nur Kacheln innerhalb der Datei-Grenzen suchen (spart SD-Zugriffe bei ganz Deutschland)
    double fs = max(s, pm.bb[0] / 1e6), fn = min(n, pm.bb[2] / 1e6), fw = max(w, pm.bb[1] / 1e6), fe = min(e, pm.bb[3] / 1e6);
    MapFile mf; if (!mf.open(pm.path)) continue;
    for (int32_t r = (int32_t)floor(fs / dl); r <= (int32_t)floor(fn / dl); r++)
      for (int32_t c = (int32_t)floor(fw / dn); c <= (int32_t)floor(fe / dn); c++) {
        uint32_t off, len;
        if (pmapFind(mf, lv, r, c, off, len)) { drawTile(g, mf, off, len, r, c, lv, p, pass, mpp); any = true; }
      }
    mf.close();
  }
  return any;
}

void drawLabels(M5Canvas &g) {
  for (int a = 1; a < mapLabelN; a++) {          // wichtige Orte zuerst
    MapLabel v = mapLabels[a]; int b = a - 1;
    while (b >= 0 && mapLabels[b].cls > v.cls) { mapLabels[b + 1] = mapLabels[b]; b--; }
    mapLabels[b + 1] = v;
  }
  int16_t bx0[MAX_LABELS], by0[MAX_LABELS], bx1[MAX_LABELS]; int nb = 0;
  g.setFont(F_SMALL);
  static const uint16_t lc[5] = {COL_INK, COL_SOFT, COL_SOFT, COL_DIM, COL_DIM};
  for (int i = 0; i < mapLabelN; i++) {
    MapLabel &L = mapLabels[i];
    String pl = ascii(L.name);
    int ty = L.y - 6 < 4 ? L.y + 6 : L.y - 6;
    int w = g.textWidth(pl.c_str()), x0 = L.x - w / 2, y0 = ty;
    if (x0 + w < 0 || x0 > 240 || L.y < 0 || L.y > MAP_H - 1 || ty < 15) continue;   // oben: Info-Kästen
    bool clash = false;
    for (int j = 0; j < nb && !clash; j++) clash = x0 < bx1[j] + 4 && x0 + w + 4 > bx0[j] && abs(y0 - by0[j]) < 11;
    if (clash) continue;
    g.fillCircle(L.x, L.y, 1, lc[L.cls]);
    g.setTextDatum(middle_center);
    g.setTextColor(COL_BG);
    for (int d = -1; d <= 1; d += 2) { g.drawString(pl.c_str(), L.x + d, ty); g.drawString(pl.c_str(), L.x, ty + d); }
    g.setTextColor(lc[L.cls]);
    g.drawString(pl.c_str(), L.x, ty);
    g.setTextDatum(top_left);
    if (nb < MAX_LABELS) { bx0[nb] = x0; by0[nb] = y0; bx1[nb] = x0 + w; nb++; }
  }
}

// Ebene neu zeichnen, wenn sich etwas geändert hat
struct LayerKey { double lat, lon; uint8_t zoom; uint32_t gen; int maps; };
LayerKey layerKey = {NAN, NAN, 255, 0, -1};
bool layerHasBase = false;
void mapLayerInvalidate() { layerKey.maps = -1; }
void mapLayerFree() { if (mapLayerOk) { mapLayer.deleteSprite(); mapLayerOk = false; } layerKey.maps = -1; }
uint32_t layerMs = 0;

uint32_t layerFullAt = 0;   // 0.7.1: nach dem Verschieben Ortsnamen einmal sauber nachziehen

bool renderRegion(const MapProj &q, int x0, int y0, int x1, int y1, bool labels) {
  rx0 = x0; ry0 = y0; rx1 = x1; ry1 = y1; stripMode = !labels;
  mapLayer.setClipRect(x0, y0, x1 - x0, y1 - y0);
  mapLayer.fillRect(x0, y0, x1 - x0, y1 - y0, COL_BG);
  if (labels) mapLabelN = 0;
  bool base = pmapN && drawBasemap(mapLayer, q, 0);
  for (int i = cellN - 1; i >= 0; i--) drawHexCell(mapLayer, q, cells[i], base);   // ferne zuerst
  if (base) { drawBasemap(mapLayer, q, 1); if (labels) drawLabels(mapLayer); }
  mapLayer.clearClipRect();
  rx0 = 0; ry0 = 0; rx1 = 240; ry1 = MAP_H; stripMode = false;
  return base;
}

void renderLayer(const MapProj &p) {
  LayerKey k = {p.lat0, p.lon0, mapZoom, cellsGen, pmapN};
  bool same = k.lat == layerKey.lat && k.lon == layerKey.lon && k.zoom == layerKey.zoom && k.gen == layerKey.gen && k.maps == layerKey.maps;
  bool due = layerFullAt && (int32_t)(millis() - layerFullAt) >= 0;
  if (same && !due) return;
  uint32_t t0 = millis();
  MapProj q = p; q.oy = MAP_CY - MAP_Y0;
  bool full = true;
  if (!same && k.zoom == layerKey.zoom && k.gen == layerKey.gen && k.maps == layerKey.maps && !isnan(layerKey.lat)) {
    // nur verschoben: altes Bild schieben, neu nur den freigewordenen Streifen zeichnen
    int dx = q.x(layerKey.lon) - MAP_CX, dy = q.y(layerKey.lat) - q.oy;
    if (abs(dx) <= 160 && abs(dy) <= MAP_H - 40) {
      mapLayer.setBaseColor(COL_BG);
      mapLayer.scroll(dx, dy);
      bool b = layerHasBase;
      if (dx > 0) b |= renderRegion(q, 0, 0, dx, MAP_H, false);
      if (dx < 0) b |= renderRegion(q, 240 + dx, 0, 240, MAP_H, false);
      if (dy > 0) b |= renderRegion(q, 0, 0, 240, dy, false);
      if (dy < 0) b |= renderRegion(q, 0, MAP_H + dy, 240, MAP_H, false);
      layerHasBase = b;
      layerFullAt = millis() + 700;
      full = false;
    }
  }
  if (full) { layerHasBase = renderRegion(q, 0, 0, 240, MAP_H, true); layerFullAt = 0; }
  layerKey = k;
  layerMs = millis() - t0;
  if (full) Serial.printf("MAP Bild %u ms (zoom %u m/px)\n", (unsigned)layerMs, ZOOM_MPP[mapZoom]);
}

String fmtAge(uint32_t secs) {
  if (secs < 3600) return String(secs / 60) + " min";
  if (secs < 172800) return String(secs / 3600) + " h";
  return String(secs / 86400) + " Tg";
}

void drawScaleBar() {
  static const uint32_t nice[] = {10, 20, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000};
  float mpp = ZOOM_MPP[mapZoom];
  uint32_t m = nice[0];
  for (uint32_t v : nice) if (v / mpp <= 60) m = v;
  int w = (int)(m / mpp);
  int x = 4, y = MAP_Y1 - 5;
  canvas.fillRect(x - 2, y - 9, w + 4 + 30, 13, COL_BG);
  canvas.drawFastHLine(x, y, w, COL_INK);
  canvas.drawFastVLine(x, y - 3, 4, COL_INK); canvas.drawFastVLine(x + w, y - 3, 4, COL_INK);
  txt(x + w + 4, y - 2, m >= 1000 ? String(m / 1000) + " km" : String(m) + " m", COL_INK, F_SMALL, middle_left);
}

void drawLegend() {   // 0.7.0: h = Hilfe: Tasten links, Farben rechts
  int x = 4, y = 27, w = 232, h = 106;
  canvas.fillRoundRect(x, y, w, h, 4, COL_BG);
  canvas.drawRoundRect(x, y, w, h, 4, COL_LINE2);
  static const char *keys[][2] = {{"+ -", "Zoom"}, {"; . , /", "verschieben"}, {"c", "zu mir, nah"}, {"w", "Daten laden"},
                                  {"Enter", "Mapper an/aus"}, {"p", "jetzt senden"}, {"x x", "Spur löschen"}, {"h", "Hilfe zu"}, {"Esc", "zurück"}};
  static const char *tkeys[][2] = {{"+ -", "Zoom"}, {"; . , /", "verschieben"}, {"c", "zu mir, nah"}, {"n", "nächster"},
                                   {"w", "Daten laden"}, {"h", "Hilfe zu"}, {"Esc", "Tracker-Liste"}};
  if (mapTrk) {                                         // 0.7.5: eigene Hilfe für die Tracker-Karte
    for (int i = 0; i < 7; i++) {
      int yy = y + 8 + i * 11;
      txt(x + 6, yy, tkeys[i][0], COL_MINT, F_SMALL, middle_left);
      txt(x + 58, yy, tkeys[i][1], COL_SOFT, F_SMALL, middle_left);
    }
    int lx = x + 152, yy = y + 8;
    canvas.drawFastVLine(lx - 6, y + 5, h - 10, COL_LINE2);
    auto dia = [](int cx, int cy, uint16_t c) { canvas.fillTriangle(cx, cy - 4, cx - 3, cy, cx + 3, cy, c); canvas.fillTriangle(cx, cy + 4, cx - 3, cy, cx + 3, cy, c); };
    dia(lx + 4, yy, 0xF81F); txt(lx + 12, yy, "Tracker", COL_SOFT, F_SMALL, middle_left);
    dia(lx + 4, yy + 11, COL_DIM); txt(lx + 12, yy + 11, "> 3 h alt", COL_SOFT, F_SMALL, middle_left);
    canvas.drawCircle(lx + 4, yy + 22, 4, 0xF81F); txt(lx + 12, yy + 22, "gewählt", COL_SOFT, F_SMALL, middle_left);
    canvas.fillCircle(lx + 4, yy + 33, 3, COL_INK); txt(lx + 12, yy + 33, "ich", COL_SOFT, F_SMALL, middle_left);
    return;
  }
  for (int i = 0; i < 9; i++) {
    int yy = y + 8 + i * 11;
    txt(x + 6, yy, keys[i][0], COL_MINT, F_SMALL, middle_left);
    txt(x + 58, yy, keys[i][1], COL_SOFT, F_SMALL, middle_left);
  }
  int lx = x + 152;
  canvas.drawFastVLine(lx - 6, y + 5, h - 10, COL_LINE2);
  const char *names[4] = {"Funkloch", "schwach", "mittel", "gut"};
  for (int k = 3; k >= 0; k--) {
    int yy = y + 8 + (3 - k) * 11;
    if (k) canvas.fillRect(lx, yy - 3, 8, 7, CELL_FILL[k]);
    canvas.drawRect(lx, yy - 3, 8, 7, CELL_EDGE[k]);
    txt(lx + 12, yy, names[k], COL_SOFT, F_SMALL, middle_left);
  }
  int yy = y + 52;
  canvas.fillCircle(lx + 4, yy, 2, COL_TRAIL_OK); txt(lx + 12, yy, "Antwort", COL_SOFT, F_SMALL, middle_left);
  canvas.fillCircle(lx + 4, yy + 11, 2, COL_TRAIL_NO); txt(lx + 12, yy + 11, "keine", COL_SOFT, F_SMALL, middle_left);
  canvas.fillTriangle(lx + 4, yy + 18, lx + 1, yy + 24, lx + 7, yy + 24, COL_CYAN); txt(lx + 12, yy + 22, "Gateway", COL_SOFT, F_SMALL, middle_left);
  canvas.drawFastHLine(lx, yy + 33, 9, COL_LINK); canvas.drawFastHLine(lx, yy + 34, 9, COL_LINK);
  txt(lx + 12, yy + 33, "verbunden", COL_SOFT, F_SMALL, middle_left);
  txt(lx, yy + 45, String("Bild ") + String(layerMs) + " ms", COL_DIM, F_SMALL, middle_left);
}

void drawMapCorner() {   // 0.7.1: auf der Karte keine Uhr/Akku mehr - nur Warnung bei schwachem Akku
  int bat = batteryPercent();
  if (bat <= 15) { canvas.fillRoundRect(209, 2, 29, 11, 3, COL_BG); iconBattery(213, 4, bat); }
}

void drawMap() {
  canvas.fillScreen(COL_BG);
  if (!mapHaveCenter()) {
    txt(120, 52, "Noch keine Position", COL_INK, F_BOLD, middle_center);
    txt(120, 72, "Auf GPS-Fix warten, dann", COL_DIM, F_BODY, middle_center);
    txt(120, 90, "w = Karte per WLAN laden", COL_DIM, F_BODY, middle_center);
    if (!showToast()) { int x = keycap(3, "w", "laden"); keycap(x, "Esc", "zurück"); }
    return;
  }
  MapProj p; p.set(mapCLat, mapCLon, ZOOM_MPP[mapZoom]);
  if (!mapLayerOk && !netBusy) {
    mapLayerOk = mapLayer.createSprite(240, MAP_H) != nullptr;
    if (!mapLayerOk) Serial.printf("MAPLAYER kein Speicher: frei %u, größter Block %u\n", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxAllocHeap());
  }
  canvas.setClipRect(0, MAP_Y0, 240, MAP_H);
  if (mapLayerOk) { renderLayer(p); mapLayer.pushSprite(&canvas, 0, MAP_Y0); }
  else {   // 0.6.9: kein Speicher für die Zwischenebene -> direkt zeichnen (langsamer, aber Karte + Hexe sind da)
    mapLabelN = 0;
    bool base = pmapN && drawBasemap(canvas, p, 0);
    for (int i = cellN - 1; i >= 0; i--) drawHexCell(canvas, p, cells[i], base);
    if (base) { drawBasemap(canvas, p, 1); drawLabels(canvas); }
    layerHasBase = base;
  }
  // Gateways (Position nur ungefähr, ~1 km gerundet); Namen nicht übereinander schreiben
  int lx[12], ly[12], ln = 0;
  for (int i = 0; i < MAX_CONTACTS; i++) {
    if (!contacts[i].used || isnan(contacts[i].lat) || (contacts[i].lat == 0 && contacts[i].lon == 0)) continue;
    int x = p.x(contacts[i].lon), y = p.y(contacts[i].lat);
    if (x < -40 || x > 280 || y < MAP_Y0 - 10 || y > MAP_Y1 + 10) continue;
    bool near = inRange(i);
    canvas.fillTriangle(x, y - 4, x - 3, y + 2, x + 3, y + 2, near ? COL_CYAN : COL_LINE2);
    if (ZOOM_MPP[mapZoom] > 40) continue;
    bool clash = false;
    for (int j = 0; j < ln; j++) if (abs(lx[j] - x) < 50 && abs(ly[j] - y) < 9) clash = true;
    if (clash) continue;
    txt(x + 5, y - 1, contacts[i].name, near ? COL_CYAN : COL_DIM, F_SMALL, middle_left, 70);
    if (ln < 12) { lx[ln] = x; ly[ln] = y; ln++; }
  }
  // 0.7.0: gelbe Linien = welches Gateway hat geantwortet (letzte 3 Minuten), vom Sendeort zum Gateway
  for (int i = 0; i < MAX_HEARD; i++) {
    const Heard &h = heard[i];
    if (!h.at || millis() - h.at > 180000UL) continue;
    int ci = findContact(h.node);
    if (ci < 0 || isnan(contacts[ci].lat) || (contacts[ci].lat == 0 && contacts[ci].lon == 0)) continue;
    double sLat = NAN, sLon = NAN;
    for (uint16_t k = 0; k < trailN; k++) {
      const TrailPt &t = trail[(trailHead + TRAIL_N - 1 - k) % TRAIL_N];     // neueste zuerst
      if (t.seq == h.seq) { sLat = t.lat / 1e6; sLon = t.lon / 1e6; break; }
    }
    if (isnan(sLat) && gps.location.isValid()) { sLat = gps.location.lat(); sLon = gps.location.lng(); }
    if (isnan(sLat)) continue;
    int x0 = constrain(p.x(sLon), -2000, 2240), y0 = constrain(p.y(sLat), -2000, 2135);
    int x1 = constrain(p.x(contacts[ci].lon), -2000, 2240), y1 = constrain(p.y(contacts[ci].lat), -2000, 2135);
    canvas.drawLine(x0, y0, x1, y1, COL_LINK);
    canvas.drawLine(x0 + 1, y0, x1 + 1, y1, COL_LINK);
    if (x1 > -20 && x1 < 240 && y1 > MAP_Y0 && y1 < MAP_Y1) {
      canvas.fillTriangle(x1, y1 - 5, x1 - 4, y1 + 3, x1 + 4, y1 + 3, COL_LINK);
      String lb = String(contacts[ci].name) + " " + String(h.upRssi);
      int tw = textWidthU(lb) + 4, tx = x1 + 6 + tw > 238 ? x1 - 6 - tw : x1 + 6;
      canvas.fillRoundRect(tx, y1 - 6, tw, 11, 2, COL_BG);
      txt(tx + 2, y1, lb, COL_LINK, F_SMALL, middle_left);
    }
  }
  // 0.7.4: eigene Tracker (Raute + Name)
  for (int i = 0; mapTrk && i < trkN; i++) {
    const TrkVal &t = trk[i];
    int x = p.x(t.lon), y = p.y(t.lat);
    if (x < -20 || x > 260 || y < MAP_Y0 - 10 || y > MAP_Y1 + 10) continue;
    bool old = nowEpoch() && t.obs && nowEpoch() - t.obs > 3 * 3600;
    uint16_t c = old ? COL_DIM : 0xF81F;   // magenta
    if (i == trkSel) canvas.drawCircle(x, y, 9, c);
    canvas.fillTriangle(x, y - 6, x - 5, y, x + 5, y, c); canvas.fillTriangle(x, y + 6, x - 5, y, x + 5, y, c);
    canvas.drawCircle(x, y, 1, COL_BG);
    String lb = String(t.name);
    int tw = textWidthU(lb) + 4, tx = x + 8 + tw > 238 ? x - 8 - tw : x + 8;
    canvas.fillRoundRect(tx, y - 6, tw, 11, 2, COL_BG);
    txt(tx + 2, y, lb, c, F_SMALL, middle_left);
  }
  // Spur: älteste zuerst, damit die neuesten Punkte obenauf liegen
  for (uint16_t k = 0; k < trailN; k++) {
    const TrailPt &t = trail[(trailHead + TRAIL_N - trailN + k) % TRAIL_N];
    int x = p.x(t.lon / 1e6), y = p.y(t.lat / 1e6);
    if (x < -3 || x > 243 || y < MAP_Y0 - 3 || y > MAP_Y1 + 3) continue;
    if (t.st == 2) { canvas.fillCircle(x, y, 3, COL_BG); canvas.fillCircle(x, y, 2, COL_TRAIL_OK); }
    else if (t.st == 3) { canvas.fillCircle(x, y, 3, COL_BG); canvas.fillCircle(x, y, 2, COL_TRAIL_NO); }
    else if (t.st == 1) canvas.drawCircle(x, y, 2, COL_CYAN);
    else canvas.fillRect(x - 1, y - 1, 2, 2, COL_TRAIL_UNK);
  }
  // eigene Position
  if (gps.location.isValid()) {
    int x = p.x(gps.location.lng()), y = p.y(gps.location.lat());
    canvas.fillCircle(x, y, 5, COL_BG);
    canvas.fillCircle(x, y, 4, COL_INK);
    canvas.fillCircle(x, y, 2, mapperOn ? COL_GREEN : COL_DIM);
  } else if (mapFollow) {
    canvas.drawCircle(MAP_CX, MAP_CY, 4, COL_DIM);
  }
  if (!mapFollow) { canvas.drawFastHLine(MAP_CX - 4, MAP_CY, 9, COL_SOFT); canvas.drawFastVLine(MAP_CX, MAP_CY - 4, 9, COL_SOFT); }
  canvas.clearClipRect();
  // Info-Kasten oben links
  String l1 = mapperOn ? String("Mapper AN " + mapNote) : String("Mapper aus");
  if (mapTrk && trkN) {                                  // 0.7.5: Tracker-Karte: gewählter Tracker
    const TrkVal &t = trk[constrain(trkSel, 0, trkN - 1)];
    String a = String(t.name) + "  " + sensAge(t.obs), b = trkDist(t) + (t.bat >= 0 ? "  Akku " + String(t.bat) + " %" : String(""));
    canvas.setFont(F_SMALL);
    int w = min(max(textWidthU(a), textWidthU(b)) + 9, 200);
    canvas.fillRoundRect(2, 2, w, 22, 3, COL_BG);
    txt(6, 8, a, 0xF81F, F_SMALL, middle_left, 194);
    txt(6, 18, b, COL_SOFT, F_SMALL, middle_left, 194);
    drawMapCorner(); drawScaleBar();
    if (layerHasBase) { canvas.fillRect(150, MAP_Y1 - 9, 90, 9, COL_BG); txt(238, MAP_Y1 - 5, "(c) OpenStreetMap", COL_DIM, F_SMALL, middle_right); }
    if (mapLegend) drawLegend();
    if (!showToast() && !mapLegend && millis() < mapHintUntil) {
      canvas.fillRoundRect(84, MAP_Y1 - 30, 72, 13, 6, COL_LINE);
      txt(120, MAP_Y1 - 24, "h = Hilfe", COL_INK, F_SMALL, middle_center);
    }
    return;
  }
  // 0.7.1: gemappte Hexe der letzten 24 h statt Gesamtzahl der geladenen Hexe
  String l2 = String(hex24Count()) + " neue Hexe/24h";
  if (!cellN) l2 += "  w = laden";
  if (!sdOk) l2 += "  SD fehlt";                       // 0.6.9: sagen, warum keine Straßenkarte da ist
  else if (!pmapN) l2 += "  keine Karte";
  canvas.setFont(F_SMALL);
  int w = min(max(textWidthU(l1), textWidthU(l2)) + 9, 176);
  canvas.fillRoundRect(2, 2, w, 22, 3, COL_BG);
  txt(6, 8, l1, mapperOn ? COL_MINT : COL_DIM, F_SMALL, middle_left, 170);
  txt(6, 18, l2, cellN ? COL_SOFT : COL_AMBER, F_SMALL, middle_left, 170);
  drawMapCorner();
  drawScaleBar();
  if (layerHasBase) {   // Pflichtangabe OpenStreetMap (ODbL)
    canvas.fillRect(150, MAP_Y1 - 9, 90, 9, COL_BG);
    txt(238, MAP_Y1 - 5, "(c) OpenStreetMap", COL_DIM, F_SMALL, middle_right);
  }
  if (mapLegend) drawLegend();
  if (!showToast() && !mapLegend && millis() < mapHintUntil) {   // statt Fußzeile: kurzer Hinweis
    canvas.fillRoundRect(84, MAP_Y1 - 30, 72, 13, 6, COL_LINE);
    txt(120, MAP_Y1 - 24, "h = Hilfe", COL_INK, F_SMALL, middle_center);
  }
}

// ------------------------------------------------------------------ Tastatur
void onKey(char ch, bool enter, bool del) {
  dirty = true;
  lastKeyMs = millis();
  if (screen == S_CHARGE) {
    if (screenOff) { setScreen(true); chargeWakeMs = millis(); return; }   // erst nur aufwecken
    if (chargeMode && ch != '`') { chargeWakeMs = millis(); return; }      // im Lademodus nur Esc beendet
    if (chargeMode) leaveChargeMode(); else { screen = S_HOME; }
    return;
  }
  if (devLocked) {                                   // 0.7.6: gesperrt - nur Passwort-Eingabe
    screen = S_LOCK;
    if (lockWaitUntil && (int32_t)(lockWaitUntil - millis()) > 0) return;
    if (enter) {
      if (lockCheck(input)) { devLocked = false; lockFails = 0; lockWaitUntil = 0; screen = S_HOME; sel = 0; }
      else { lockFails++; if (lockFails >= 5) lockWaitUntil = millis() + 30000UL * (lockFails - 4); }
      input = "";
    } else if (del) { if (input.length()) input.remove(input.length() - 1); }
    else if (ch && ch != '`' && input.length() < 64) input += ch;
    return;
  }
  if (ch == '`') {  // Esc
    homeHelp = false;
    if (screen == S_TEXT && textTarget >= 2) { screen = S_SETTINGS; sel = SET_LOCK; input = ""; lockFirst = ""; return; }
    if (screen == S_CHAT) { screen = S_CONTACTS; input = ""; buildContactOrder(); }
    else if (screen == S_TEXT || screen == S_WIFI) { screen = S_SETTINGS; sel = SET_WIFI; input = ""; }
    else if (screen == S_MAP && mapTrk) { screen = S_TRACKERS; mapTrk = false; mapLegend = false; }
    else { screen = S_HOME; sel = 0; }
    return;
  }
  switch (screen) {
    case S_HOME:
      if (ch == '1') screen = S_MAPPER;
      else if (ch == '2') { screen = S_CONTACTS; sel = 0; buildContactOrder(); }
      else if (ch == '3') { screen = S_MAP; mapTrk = false; mapHintUntil = millis() + 3000; }
      else if (ch == 'i') screen = S_INFO;
      else if (ch == 's') { screen = S_SENSORS; sensDetail = false; }
      else if (ch == 't') { screen = S_TRACKERS; }
      else if (ch == '4') { screen = S_SETTINGS; sel = 0; }
      else if (ch == 'l') enterChargeMode();
      else if (ch == 'h') homeHelp = !homeHelp;
      else if (ch == 'z') { if (lockSet()) lockNow(); else setStatus("Erst unter 4 Setup > Gerätesperre Passwort festlegen"); }
      break;
    case S_TRACKERS:
      if (ch == ';') trkSel = max(0, trkSel - 1);
      else if (ch == '.') trkSel = min(max(0, trkN - 1), trkSel + 1);
      else if (enter && trkN) {                    // Karte auf den Tracker
        mapFollow = false; mapCLat = trk[trkSel].lat; mapCLon = trk[trkSel].lon;
        if (ZOOM_MPP[mapZoom] > 80) mapZoom = 5;
        screen = S_MAP; mapTrk = true; mapLegend = false; mapHintUntil = millis() + 3000;
      }
      else if (ch == 'f') sensorQuery(true);
      else if (ch == 'w') syncContacts();
      break;
    case S_SENSORS:
      if (ch == ';') sensSel = max(0, sensSel - 1);
      else if (ch == '.') sensSel = min(max(0, sensN - 1), sensSel + 1);
      else if (enter && sensN) sensDetail = !sensDetail;
      else if (ch == 'f') sensorQuery(true);
      else if (ch == 'w') syncContacts();
      break;
    case S_MAPPER:
      if (enter) { mapperOn = !mapperOn; mapNote = mapperOn ? "startet" : ""; framesSinceAsk = 255; }
      else if (ch == ';') heardScroll = max(0, heardScroll - 1);
      else if (ch == '.') heardScroll++;
      else if (ch == 'p') sendNow = true;
      else if (ch == 'k') { screen = S_MAP; mapTrk = false; mapHintUntil = millis() + 3000; }
      else if (ch == 'f') {
        if (lastPingMs && millis() - lastPingMs < PING_GAP_MS)
          setStatus("SF12-Ping wieder in " + String((PING_GAP_MS - (millis() - lastPingMs)) / 60000 + 1) + " min");
        else { pingReq = true; setStatus("SF12-Ping: sendet sobald möglich"); }
      }
      break;
    case S_MAP: {
      static uint32_t clearAskMs = 0;
      if (enter) { if (!mapTrk) { mapperOn = !mapperOn; mapNote = mapperOn ? "startet" : ""; framesSinceAsk = 255; } }
      else if (ch == '=' || ch == '+') { if (mapZoom > 0) { mapZoom--; prefs.putUChar("mapZ2", mapZoom); } }
      else if (ch == '-' || ch == '_') { if (mapZoom < ZOOM_N - 1) { mapZoom++; prefs.putUChar("mapZ2", mapZoom); } }
      else if ((ch == ';' || ch == '.' || ch == ',' || ch == '/') && !isnan(mapCLat)) {
        double m = 40.0 * ZOOM_MPP[mapZoom];                 // 40 Pixel je Tastendruck
        double dLat = m / 111132.0, dLon = m / (111320.0 * cos(mapCLat * DEG_TO_RAD));
        if (ch == ';') mapCLat += dLat; else if (ch == '.') mapCLat -= dLat;
        else if (ch == ',') mapCLon -= dLon; else mapCLon += dLon;
        mapFollow = false;
      }
      else if (ch == 'c') {                     // 0.7.5: zurück zu mir, ganz nah heran
        mapFollow = true; mapZoom = 0; prefs.putUChar("mapZ2", mapZoom);
        if (!gps.location.isValid()) setStatus("Kein GPS-Fix - Mitte folgt, sobald Fix da");
      }
      else if (ch == 'n' && mapTrk && trkN) {   // nächster Tracker
        trkSel = (trkSel + 1) % trkN; mapFollow = false; mapCLat = trk[trkSel].lat; mapCLon = trk[trkSel].lon;
      }
      else if (mapTrk && (ch == 'p' || ch == 'x')) {}
      else if (ch == 'h') mapLegend = !mapLegend;
      else if (ch == 'p') sendNow = true;
      else if (ch == 'w') syncContacts();
      else if (ch == 'x') {
        if (clearAskMs && millis() - clearAskMs < 4000) { trailClear(); clearAskMs = 0; setStatus("Spur gelöscht"); }
        else { clearAskMs = millis(); setStatus("Nochmal x = eigene Spur löschen"); }
      }
      break;
    }
    case S_CONTACTS: {
      int n = contactCount();
      if (ch == ';') sel = max(0, sel - 1);
      else if (ch == '.') sel = min(max(0, n - 1), sel + 1);
      else if (enter && n) { chatContact = contactAt(sel); screen = S_CHAT; input = ""; }
      break;
    }
    case S_CHAT:
      if (enter) { if (startSend(chatContact, input)) input = ""; }
      else if (del) { if (input.length()) input.remove(input.length() - 1); }
      else if (ch && input.length() < MAX_TEXT) input += ch;
      break;
    case S_SETTINGS:
      if (ch == ';') sel = max(0, sel - 1);
      else if (ch == '.') sel = min(SET_N - 1, sel + 1);
      else if (ch == ',') changeSetting(sel, -1);
      else if (ch == '/') changeSetting(sel, +1);
      else if (enter && sel == SET_BEACON) {
        beaconScanUntil = beaconScan() ? 0 : (millis() + 600000UL) | 1;
        setStatus(beaconScan() ? "Höre 10 min auf SF12 - Beacons lernen" : "Beacon-Suche aus - Chat hört wieder");
        if (radioOk && !ackWindowUntil) startRx();
      }
      else if (enter && sel == SET_WIFI) scanWifi();
      else if (enter && sel == SET_SYNC) syncContacts();
      else if (enter && sel == SET_MAPS) mapListAction();
      else if (enter && sel == SET_SDFMT) sdFormatAction();
      else if (enter && sel == SET_FW) checkUpdate();
      else if (enter && sel == SET_LOCK) { screen = S_TEXT; textTarget = lockSet() ? 4 : 2; input = ""; lockFirst = ""; }
      break;
    case S_WIFI:
      if (ch == ';') sel = max(0, sel - 1);
      else if (ch == '.') sel = min(netN, sel + 1);
      else if (enter) {
        if (sel >= netN) { screen = S_TEXT; textTarget = 0; input = ""; }
        else if (netOpen[sel]) {
          wifiSsid = netSsid[sel]; wifiPass = "";
          if (saveWifi()) setStatus("Offenes WLAN gespeichert - Enter = laden");
          screen = S_SETTINGS; sel = SET_SYNC;
        } else {
          bool same = netSsid[sel] == wifiSsid;
          wifiSsid = netSsid[sel]; screen = S_TEXT; textTarget = 1; input = same ? wifiPass : String("");
        }
      }
      break;
    case S_TEXT:
      if (enter && textTarget >= 2) {                // 0.7.6: Gerätesperre
        if (textTarget == 2) {
          if (input.length() < 4) setStatus("Mindestens 4 Zeichen");
          else { lockFirst = input; textTarget = 3; }
        } else if (textTarget == 3) {
          if (input == lockFirst) { lockStore(input); screen = S_SETTINGS; sel = SET_LOCK; setStatus("Sperre an - beim Start und mit z"); }
          else { textTarget = 2; setStatus("Nicht gleich - nochmal"); }
          lockFirst = "";
        } else {
          if (lockCheck(input)) { prefs.remove("lockH"); prefs.remove("lockS"); screen = S_SETTINGS; sel = SET_LOCK; setStatus("Sperre aus"); }
          else setStatus("Passwort falsch");
        }
        input = "";
      } else if (enter) {
        if (textTarget == 0) { input.trim(); wifiSsid = input; input = ""; textTarget = 1; }
        else {
          wifiPass = input; input = "";
          screen = S_SETTINGS; sel = SET_SYNC;
          if (saveWifi()) setStatus("WLAN gespeichert - Enter = Gateways laden");
        }
      } else if (del) { if (input.length()) input.remove(input.length() - 1); }
      else if (ch && input.length() < 64) input += ch;
      break;
    default: break;
  }
}

void keyboardLoop() {
  if (!M5Cardputer.Keyboard.isChange() || !M5Cardputer.Keyboard.isPressed()) return;
  Keyboard_Class::KeysState ks = M5Cardputer.Keyboard.keysState();
  if (ks.enter) onKey(0, true, false);
  if (ks.del) onKey(0, false, true);
  for (char c : ks.word) onKey(c, false, false);
}

// ------------------------------------------------------------------ USB-Befehle
void serialLoop() {
  static String buf;
  while (Serial.available()) {
    char c = Serial.read();
    if (c != '\n' && c != '\r') { buf += c; continue; }
    String cmd = buf; buf = ""; cmd.trim();
    if (!cmd.length()) continue;
    if (devLocked && cmd != "id" && cmd != "bat") { Serial.println("gesperrt"); continue; }
    char b64[48];
    if (cmd == "id") {
      pc::b64encode(me.pub, 32, b64);
      Serial.printf("node_id %s\npublic_key %s\nrelease_key %s\n", me.idHex, b64, releaseFingerprint().c_str());
    } else if (cmd.startsWith("add ")) {          // add <Name> <PublicKeyBase64>
      int s = cmd.lastIndexOf(' ');
      String name = cmd.substring(4, s); name.trim();
      uint8_t pub[48];
      if (s > 4 && pc::b64decode(cmd.substring(s + 1).c_str(), pub, sizeof(pub)) == 32) {
        int i = addContact(pub, name.c_str());
        Serial.printf(i >= 0 ? "ok %d\n" : "voll\n", i);
      } else Serial.println("Format: add <Name> <PublicKeyBase64>");
    } else if (cmd == "contacts") {
      for (int i = 0; i < MAX_CONTACTS; i++) if (contacts[i].used) {
        char h[17]; pc::toHex(contacts[i].id, 8, h);
        Serial.printf("%2d %s %s intro=%d pos=%.4f,%.4f\n", i, h, contacts[i].name, contacts[i].introduced,
                      contacts[i].lat, contacts[i].lon);
      }
    } else if (cmd.startsWith("pos ")) {           // pos <Index> <Lat> <Lon>
      int a = cmd.indexOf(' ', 4), b = cmd.indexOf(' ', a + 1);
      int i = cmd.substring(4, a).toInt();
      if (a > 0 && b > 0 && i >= 0 && i < MAX_CONTACTS && contacts[i].used) {
        contacts[i].lat = cmd.substring(a + 1, b).toFloat();
        contacts[i].lon = cmd.substring(b + 1).toFloat();
        saveContacts(); Serial.println("ok");
      } else Serial.println("Format: pos <Index> <Lat> <Lon>");
    } else if (cmd == "heard") {
      for (auto &h : heard) if (h.at)
        Serial.printf("%s up %d/%.1f down %d/%.1f seq %lu vor %lus\n", idShort(h.node).c_str(), h.upRssi, h.upSnr,
                      h.downRssi, h.downSnr, (unsigned long)h.seq, (unsigned long)((millis() - h.at) / 1000));
    } else if (cmd.startsWith("del ")) {
      int i = cmd.substring(4).toInt();
      if (i >= 0 && i < MAX_CONTACTS) { contacts[i].used = 0; saveContacts(); Serial.println("ok"); }
    } else if (cmd.startsWith("send ")) {          // send <Index> <Text>
      int s = cmd.indexOf(' ', 5);
      int i = cmd.substring(5, s).toInt();
      if (s > 0 && i >= 0 && i < MAX_CONTACTS && contacts[i].used) startSend(i, cmd.substring(s + 1));
    } else if (cmd == "selftest") {
      String log; Serial.print(runSelfTest(log) ? "SELFTEST OK\n" : "SELFTEST FAIL\n"); Serial.print(log);
    } else if (cmd == "bat") {
      Serial.printf("BAT %d mV, %d %%, usb %d, laden %d\n", M5.Power.getBatteryVoltage(), batteryPercent(),
                    (bool)Serial, chargingNow());
    } else if (cmd == "store") {
      Serial.printf("FS %s, contacts %d, wifi '%s' passlen %u\n", fsOk ? "ok" : "FEHLER", contactCount(),
                    wifiSsid.c_str(), wifiPass.length());
    } else if (cmd == "sync") {
      syncContacts();
    } else if (cmd.startsWith("wifi ")) {          // wifi <SSID> <Passwort>  (SSID ohne Leerzeichen)
      int s = cmd.indexOf(' ', 5);
      if (s > 5) { wifiSsid = cmd.substring(5, s); wifiPass = cmd.substring(s + 1);
        saveWifi(); }
    } else if (cmd == "map") {
      mapperOn = !mapperOn; lastMapMs = 0; framesSinceAsk = 255; Serial.printf("mapper %d\n", mapperOn);
    } else {
      Serial.println("Befehle: id | add <Name> <PubKeyB64> | pos <i> <Lat> <Lon> | contacts | del <i> | send <i> <Text> | map | heard | wifi <SSID> <Pass> | sync | selftest");
    }
    dirty = true;
  }
}

// ------------------------------------------------------------------ Drehung / Startbild
// rot < 0: gespeicherte Drehung laden, sonst Querformat erzwingen. 'r' auf der Startseite dreht weiter.
void applyRotation(int rot) {
  if (rot < 0) {
    rot = prefs.getChar("rot", -1);
    if (rot < 0) {
      rot = M5Cardputer.Display.getRotation();
      if (M5Cardputer.Display.width() < M5Cardputer.Display.height()) rot = (rot + 1) % 4;
    }
  }
  M5Cardputer.Display.setRotation(rot & 3);
  prefs.putChar("rot", rot & 3);
}

// Grünes "P"-Logo (links)
void drawLogoP(int cx, int cy) {
  canvas.fillRoundRect(cx - 22, cy - 22, 44, 44, 9, COL_GREEN);
  canvas.setFont(&fonts::FreeSansBold18pt7b);
  canvas.setTextDatum(middle_center);
  canvas.setTextColor(COL_BG);
  canvas.drawString("P", cx + 1, cy + 1);
  canvas.setTextDatum(top_left);
}

// Funkmast mit Wellen (rechts)
void drawMast(int cx, int cy) {
  uint16_t c = COL_SOFT;
  int top = cy - 16, bot = cy + 22;
  canvas.drawLine(cx, top, cx - 10, bot, c); canvas.drawLine(cx + 1, top, cx - 9, bot, c);
  canvas.drawLine(cx, top, cx + 10, bot, c); canvas.drawLine(cx - 1, top, cx + 9, bot, c);
  for (int k = 1; k <= 3; k++) {          // Querstreben
    int y = top + k * (bot - top) / 4, w = 10 * k / 4;
    canvas.drawLine(cx - w, y, cx + w, y, c);
  }
  canvas.drawLine(cx - 2, top + 10, cx + 5, bot - 10, c);
  canvas.drawLine(cx + 2, top + 10, cx - 5, bot - 10, c);
  canvas.fillCircle(cx, top - 2, 3, COL_GREEN);
  for (int r = 9; r <= 21; r += 6) {      // Wellen links und rechts
    canvas.drawArc(cx, top - 2, r, r - 2, 140, 220, COL_GREEN);
    canvas.drawArc(cx, top - 2, r, r - 2, 320, 359, COL_GREEN);
    canvas.drawArc(cx, top - 2, r, r - 2, 0, 40, COL_GREEN);
  }
}

// Startbildschirm mit Ladebalken; pct 0..100, Balken läuft weich nach
void splash(int pct, const char *step) {
  static int shown = 0;
  if (pct < shown) shown = 0;
  do {
    shown = min(pct, shown + 4);
    canvas.fillScreen(COL_BG);
    // Wortmarke: grünes P-Logo ist der erste Buchstabe, dahinter "AUL"
    canvas.setFont(&fonts::FreeSansBold24pt7b);
    int aw = canvas.textWidth("AUL"), lx = 104 - (44 + 3 + aw) / 2;
    drawLogoP(lx + 22, 30);
    canvas.setTextDatum(middle_left);
    canvas.setTextColor(COL_INK);
    canvas.drawString("AUL", lx + 47, 32);
    drawMast(184, 36);                       // 0.7.1: näher an die Wortmarke, nicht am Rand
    canvas.setTextDatum(middle_center);
    canvas.setFont(&fonts::FreeSans9pt7b);
    canvas.setTextColor(COL_GREEN);
    canvas.drawString("Network", 120, 64);
    canvas.setFont(&fonts::Font2);
    canvas.setTextColor(COL_SOFT);
    canvas.drawString("Public Autonomous Uplink Layer", 120, 84);
    canvas.setFont(&fonts::Font0);
    canvas.setTextColor(COL_DIM);
    canvas.drawString(step, 120, 102);
    canvas.setTextDatum(top_left);
    canvas.drawRoundRect(20, 111, 200, 10, 5, COL_LINE2);
    int w = 196 * shown / 100;
    if (w > 4) canvas.fillRoundRect(22, 113, w, 6, 3, COL_GREEN);
    canvas.setTextColor(COL_DIM);
    canvas.setCursor(3, 126); canvas.print(FW_VERSION);
    canvas.pushSprite(0, 0);
    delay(12);
  } while (shown < pct);
}

// ------------------------------------------------------------------ SD-Karte (0.6.2)
// Die SD teilt sich den SPI-Bus mit dem SX1262. Mehrere Versuche mit sinkendem Takt; auch später
// aufrufbar (Karte nachträglich eingesteckt / neu formatiert), dann ohne Neustart nutzbar.
bool sdInit() {
  static const uint32_t freqs[] = {20000000, 10000000, 4000000, 1000000};
  digitalWrite(PIN_LORA_NSS, HIGH);
  sdOk = false;
  for (uint32_t f : freqs) {
    SD.end();
    delay(20);
    if (!SD.begin(PIN_SD_CS, loraSPI, f)) { Serial.printf("SD begin %lu Hz fehlgeschlagen\n", (unsigned long)f); continue; }
    uint8_t t = SD.cardType();
    if (t == CARD_NONE) { Serial.println("SD: keine Karte"); continue; }
    const char *tn = t == CARD_SDHC ? "SDHC/XC" : t == CARD_SD ? "SD" : t == CARD_MMC ? "MMC" : "?";
    sdInfo = String(tn) + " " + String((uint32_t)(SD.totalBytes() >> 30)) + " GB, " + String(f / 1000000) + " MHz";
    sdOk = true;
    break;
  }
  if (!sdOk) sdInfo = "nicht erkannt (FAT32? richtig eingesteckt?)";
  Serial.printf("SD %s: %s\n", sdOk ? "OK" : "FEHLER", sdInfo.c_str());
  if (sdOk) { SD.mkdir("/paul"); scanMaps(); }
  if (radioOk && !ackWindowUntil) startRx();
  return sdOk;
}

// SD als FAT32 formatieren (0.6.3). Erst bestätigen (zweimal Enter in 8 s). Lässt sich die Karte
// einbinden, wird Sektor 0 genullt, damit FatFs "kein Dateisystem" sieht; dann begin(format_if_empty)
// -> f_mkfs (FAT32, exFAT gibt es in dieser Firmware nicht). Dauert je nach Karte bis ~2 min.
void sdFormatAction() {
  if (!sdFmtAskMs || millis() - sdFmtAskMs > 8000) {
    sdFmtAskMs = millis();
    setStatus("ALLES auf der SD wird gelöscht! Nochmal Enter = formatieren");
    return;
  }
  sdFmtAskMs = 0;
  splash(10, "SD-Karte wird formatiert (FAT32) ...");
  digitalWrite(PIN_LORA_NSS, HIGH);
  pmapN = 0; mapLayerInvalidate();
  SD.end(); delay(20);
  bool wiped = false;
  if (SD.begin(PIN_SD_CS, loraSPI, 10000000) || SD.begin(PIN_SD_CS, loraSPI, 4000000)) {
    static uint8_t zero[512];
    memset(zero, 0, sizeof(zero));
    wiped = SD.writeRAW(zero, 0);
    SD.end(); delay(20);
  }
  splash(30, "Formatiere - bitte warten, nicht ausschalten ...");
  uint32_t t0 = millis();
  bool ok = SD.begin(PIN_SD_CS, loraSPI, 10000000, "/sd", 5, true) || SD.begin(PIN_SD_CS, loraSPI, 4000000, "/sd", 5, true);
  Serial.printf("SD format wiped=%d ok=%d %lu ms\n", wiped, ok, (unsigned long)(millis() - t0));
  SD.end();
  splash(100, ok ? "Fertig - SD wird eingebunden" : "Formatieren fehlgeschlagen");
  delay(800);
  sdInit();
  setStatus(ok && sdOk ? "SD formatiert: " + sdInfo : String("Formatieren fehlgeschlagen - Karte prüfen"));
  if (radioOk && !ackWindowUntil) startRx();
}

// ------------------------------------------------------------------ Setup / Loop
void setup() {
  auto m5cfg = M5.config();
  M5Cardputer.begin(m5cfg, true);
  Serial.begin(115200);
  prefs.begin("paul", false);
  M5Cardputer.Display.setBrightness(90);
  applyRotation(-1);
  canvas.createSprite(240, 135);
  canvas.setTextSize(1);
  splash(10, "Starte ...");

  loadAll();
  splash(25, "Speicher + SD-Karte");
  pinMode(PIN_LORA_NSS, OUTPUT); digitalWrite(PIN_LORA_NSS, HIGH);
  pinMode(PIN_SD_CS, OUTPUT); digitalWrite(PIN_SD_CS, HIGH);
  loraSPI.begin(PIN_LORA_SCK, PIN_LORA_MISO, PIN_LORA_MOSI);
  if (sdInit()) importSdContacts();

  splash(45, "Funkmodul SX1262");
  radioOk = radioInit();
  splash(60, "Identitaet");
  loadIdentity();
  if (radioOk) startRx();                  // randomByte() hat den RX-Modus verlassen
  splash(75, "Krypto-Selbsttest");
  selfTestOk = runSelfTest(selfTestLog);
  Serial.printf("%s  node %s\n%s", FW_VERSION, me.idHex, selfTestLog.c_str());
  nvs_stats_t st;
  if (nvs_get_stats(NULL, &st) == ESP_OK)
    Serial.printf("NVS used %u free %u | FS %s %u/%u | contacts %d | wifi '%s'\n", (unsigned)st.used_entries,
                  (unsigned)st.free_entries, fsOk ? "ok" : "FEHLER", (unsigned)(fsOk ? LittleFS.usedBytes() : 0),
                  (unsigned)(fsOk ? LittleFS.totalBytes() : 0), contactCount(), wifiSsid.c_str());
  GPSSerial.begin(GPS_BAUD, SERIAL_8N1, PIN_GPS_RX, PIN_GPS_TX);
  if (!selfTestOk) setStatus("Krypto-Selbsttest FEHLER - siehe USB-Log");
  splash(90, "GPS");
  // 0.6.7: ist das eigene WLAN da, Gateways + Hexe still aktualisieren (unterwegs: nach ~3 s aufgeben)
  if (wifiSsid.length() && selfTestOk) {
    splash(95, "WLAN da? Karte + Gateways aktualisieren ...");
    wifiQuick = true;
    syncContacts();
    wifiQuick = false;
    if (status.startsWith("WLAN")) status = "";            // nicht da: kein Hinweis, gespeicherte Daten genügen
    screen = S_HOME;
  }
  lockNow();                                // 0.7.6: Gerätesperre beim Start
  splash(100, (String("Funk ") + (radioOk ? "OK" : "FEHLER") + "  -  Selbsttest " + (selfTestOk ? "OK" : "FEHLER")).c_str());
  delay(1200);
}

void loop() {
  M5Cardputer.update();
  gpsLoop();
  radioLoop();
  keyboardLoop();
  serialLoop();
  if (selfTestOk && !chargeMode) { messengerLoop(); mapperLoop(); sensorLoop(); }
  if (beaconScanUntil && !beaconScan()) {             // 10 min um: zurück auf Chat-SF
    beaconScanUntil = 0; setStatus("Beacon-Suche beendet");
    if (radioOk && !ackWindowUntil && !chargeMode) startRx();
  }
  // 0.5.3: kein automatischer Ruhe-/Ladebildschirm mehr. Der Lademodus kommt nur noch per Taste "l".
  static uint32_t lastChk = 0;
  if (millis() - lastChk > 2000) {
    lastChk = millis();
    bool ch = chargingNow();
    extPower = ch;
    if (!ch && screen == S_CHARGE && !chargeMode) { screen = S_HOME; setScreen(true); dirty = true; }
    // Ladebildschirm: nach 60 s ohne Taste Display aus
    if (screen == S_CHARGE && !screenOff && millis() - chargeWakeMs > 60000) setScreen(false);
    if (screen != S_CHARGE && screenOff) setScreen(true);
  }
  uint32_t frame = screen == S_CHARGE ? (screenOff ? 60000 : 60) : 1000;
  if (dirty || millis() - lastDraw > frame) { draw(); lastDraw = millis(); dirty = false; }
  delay(5);
}
