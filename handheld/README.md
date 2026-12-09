# PAUL Handheld

Firmware für das **M5Stack Cardputer-Adv** mit LoRa-Modul (SX1262) und GNSS als Handgerät für das PAUL-Netz:
Netzabdeckung kartieren, verschlüsselt chatten, Offline-Karte, eigene Sensoren und Tracker abfragen – auch ohne WLAN, über die PAUL-Nodes.

Lizenz: AGPL-3.0 (siehe LICENSE im Hauptordner).

## Funktionen

| Taste (Startseite) | Funktion |
|---|---|
| `1` Mapper | sendet signierte Mapper-Frames; Nodes in Reichweite antworten mit RSSI/SNR |
| `2` Chat | Ende-zu-Ende verschlüsselte Nachrichten über PAUL-Nodes |
| `3` Karte | Offline-Grundkarte (microSD), Abdeckungs-Hexe, eigene Spur, gelbe Linie zum antwortenden Gateway |
| `4` Setup | Sendeleistung, SF, Intervall, WLAN, Grundkarten, Firmware-Update, Gerätesperre |
| `s` Sensoren | eigene Sensoren (LHT52/LHT65N) mit Verlauf – per WLAN oder per Funk |
| `t` Tracker | eigene Tracker mit Entfernung/Richtung, eigene Tracker-Karte |
| `i` | eigene ID |
| `l` | Lademodus |
| `z` | sperren |
| `h` | Hilfe mit allen Tasten |

Esc (`` ` ``) führt immer zurück. Auf der Karte: `+`/`-` Zoom, `;` `.` `,` `/` verschieben, `c` zurück zu mir (ganz nah), `h` Hilfe.

## Aufbau

```
firmware/        PlatformIO-Projekt (ESP32-S3, env cardputer-adv)
  src/main.cpp     Oberfläche, Funk, Mapper, Karte, Sensoren/Tracker, WLAN-Update
  src/paul_*       Protokoll und Kryptografie (Ed25519, X25519, ChaCha20-Poly1305)
  src/selftest.cpp Krypto-Selbsttest beim Start (Vektoren aus dem Node-Code)
node/            Gegenstück auf den PAUL-Nodes
  mapper.py        Mapper-Antworten, Antwort-Budget, Sensor-Abfrage-Relay
  node-mapper.patch  Einbindung in node.py
  tests/
tools/
  hosttest/        Krypto/Protokoll-Test auf dem PC (g++, libssl-dev)
  basemap/         OSM-Extrakt -> .pmap-Grundkarten (je Bundesland)
  release.py       Firmware signieren (Ed25519) für das WLAN-Update
  make_vectors.py  Testvektoren für den Selbsttest
```

## Bauen und flashen

```sh
cd firmware
pio run -e cardputer-adv                  # bauen
pio run -e cardputer-adv -t upload        # per USB flashen (G0 halten beim Einstecken)
```

Danach kommen Updates per WLAN (Setup → Firmware). Updates sind mit Ed25519 signiert; das Gerät installiert nur Dateien mit gültiger Signatur.

Tests:

```sh
sh tools/hosttest/run.sh                               # Krypto/Protokoll
python3 node/tests/test_sensor_relay.py                # Node: Sensor-Abfrage
PAUL_REPO=.. python3 node/tests/test_handheld.py   # Node: Mapper (nutzt ../node)
```

## Sensoren und Tracker per Funk

1. Der Handheld sendet eine signierte Anfrage (80 Byte).
2. Eine PAUL-Node in Reichweite reicht sie an den Server weiter. Der Server prüft Signatur, Zeitstempel und ob der Handheld mit einem Konto verknüpft ist.
3. Die Antwort ist mit einem Schlüssel des Handhelds verschlüsselt (ChaCha20-Poly1305; den Schlüssel bekommt das Gerät einmal per WLAN/TLS). Die Node funkt sie zurück – sie kann sie nicht lesen.

## Gerätesperre

Setup → Gerätesperre. Im Gerät wird nur Salz + Hash gespeichert, nie das Passwort. Gesperrt wird beim Start, mit `z` und nach dem Lademodus. Passwort vergessen: Gerät per USB komplett neu flashen (Flash löschen) – dabei gehen ID und Einstellungen verloren.

## Funkregeln

Sendet nur in den EU868-Unterbändern mit Duty-Cycle-Kontrolle im Gerät (1 %), höchstens 14 dBm ERP.
