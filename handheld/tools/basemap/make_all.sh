#!/bin/sh
# Alle Bundesländer: Geofabrik-Extrakt laden (md5 prüfen), PMAP erzeugen, prüfen. Sachsen existiert schon.
cd "$(dirname "$0")"
B=https://download.geofabrik.de/europe/germany
for s in berlin bremen hamburg saarland schleswig-holstein mecklenburg-vorpommern thueringen sachsen-anhalt \
         brandenburg rheinland-pfalz hessen niedersachsen baden-wuerttemberg nordrhein-westfalen bayern; do
  [ -s "out/$s.pmap" ] && { echo "$s schon da"; continue; }
  echo "=== $s $(date -u +%H:%M:%S) frei $(free -m | awk '/Mem/{print $7}') MB"
  curl -sL -o "osm/$s.osm.pbf" "$B/$s-latest.osm.pbf" || { echo "$s download FEHLER"; continue; }
  want=$(curl -sL "$B/$s-latest.osm.pbf.md5" | cut -c1-32); have=$(md5sum "osm/$s.osm.pbf" | cut -c1-32)
  [ "$want" = "$have" ] || { echo "$s md5 FEHLER"; rm -f "osm/$s.osm.pbf"; continue; }
  name=$(echo "$s" | cut -c1-15)
  nice -n 10 .venv/bin/python -u make_pmap.py "osm/$s.osm.pbf" "out/$s.pmap.new" --name "$name" 2>&1 | tail -1 \
    && .venv/bin/python check_pmap.py "out/$s.pmap.new" >/dev/null && mv "out/$s.pmap.new" "out/$s.pmap" && echo "$s OK $(stat -c %s out/$s.pmap) B" \
    || echo "$s FEHLER"
  rm -f "osm/$s.osm.pbf"
done
echo "ALLE FERTIG $(date -u +%H:%M:%S)"; ls -l out/
