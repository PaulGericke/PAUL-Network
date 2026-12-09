#pragma once
// Hardware: Cardputer-Adv (Stamp-S3A) + Cap LoRa-1262 (SX1262 + AT6668 GNSS)
// Pins laut M5Stack-Doku (Cardputer Mesh Kit) und Meshtastic-Variante m5stack_cardputer_adv.

#define FW_VERSION "paul-handheld 0.7.6"

// SX1262 (EXT 2.54-14P)
#define PIN_LORA_NSS   5
#define PIN_LORA_SCK   40
#define PIN_LORA_MISO  39
#define PIN_LORA_MOSI  14
#define PIN_LORA_RST   3
#define PIN_LORA_BUSY  6
#define PIN_LORA_DIO1  4
#define LORA_TCXO_V    1.8f      // Fallback auf Quarz (0.0) falls Init scheitert

// microSD teilt sich den LoRa-SPI-Bus
#define PIN_SD_CS      12

// GNSS (UART, 115200 8N1) – MCU-Sicht
#define PIN_GPS_RX     15
#define PIN_GPS_TX     13
#define GPS_BAUD       115200

// PI4IOE5V6408 IO-Expander auf dem Cap (internes I2C G8/G9), P0 = Antennenschalter
#define IOEXP_ADDR     0x43
#define IOEXP_REG_DIR  0x03      // 1 = Ausgang
#define IOEXP_REG_OUT  0x05
#define IOEXP_REG_HIZ  0x07      // 1 = hochohmig

// ---- PAUL-Funkparameter (EU868), am Gerät unter Einstellungen änderbar ----
#define DEF_MSG_FREQ     868.3f   // = FREQUENCY der Nodes (Messenger/Beacons)
#define DEF_MSG_SF       7        // Nodes senden Messenger-Versuch 1 + ACKs auf SF7
#define DEF_MAP_SF       10
#define MAX_MAP_SF       11       // SF12 nur als Ping (Taste f), sonst sprengt es das Duty-Budget
#define NODE_ACK_BUDGET_S 10.0f   // Mapper-Antwortbudget je Node (MAPPER_ACK_BUDGET, s/h)
#define DEF_TX_DBM       12       // konduktiv
#define MAX_TX_DBM       13       // 13 dBm + 3 dBi (0,85 dBd) ≈ 14 dBm ERP = EU-Grenze 25 mW ERP
#define DEF_MAP_INTERVAL 60       // s
#define DEF_MAP_MIN_DIST 50       // m – bei Bewegung früher senden
// Mapper-Kanäle: zuerst 865–868-MHz-Band (eigenes 1 %-Budget), dann 868,0–868,6.
// 867,1 (Testbeacons) und 867,5 (Mesh-Ausweichband) bleiben frei.
static const float MAP_FREQS[] = {867.3f, 867.7f, 867.9f, 868.1f, 868.5f};
#define DEF_ACK_FREQ     867.3f   // hier antworten die Nodes ("gehoert von")

#define LORA_SYNC_PUBLIC 0x34     // LoRaWAN public (0x3444) – das hören die SX1302-Gateways
#define LORA_BW          125.0f
#define LORA_CR          5        // 4/5
#define LORA_PREAMBLE    8

// Messenger (identisch zu messenger.py)
#define MAX_TEXT         120
#define MSG_ATTEMPTS     3
#define ACK_WAIT_MS      30000UL
#define MAX_CONTACTS     64
#define INBOX_SIZE       40

// Firmware-Update per WLAN: Manifest + Release-Key (Ed25519, Base64). Leer = Update aus.
#define OTA_MANIFEST_URL   "https://paulnetwork.io/handheld/firmware.json"
#define OTA_RELEASE_PUBKEY "KwMDMgkT+xzJNzzxAYbCn75+k+7QykGFoj8B1ShPuEc="  // Fingerprint b547466e461861bd

// Karte (0.5.8): Coverage-Hexe vom Server (H3 Res. 8), eigene Mapper-Spur
#define CELLS_URL        "https://paulnetwork.io/v1/mapper/cells"
#define SENSORS_URL      "https://paulnetwork.io/v1/mapper/sensors"   // 0.7.2: eigene Sensoren (verknüpftes Konto)
#define CELLS_KM         300      // Umkreis beim Laden (0.5.9: 30 -> 100 km, ~400 Hexe / 13 KB)
#define MAX_CELLS        1200     // ~43 KB RAM, nächste zuerst
#define TRAIL_N          400      // Spurpunkte (Ring, im Flash gesichert)
