#!/bin/sh
# Backup: sqlite db + recovery artifact export. Usage: scripts/backup.sh [db] [outdir]
set -eu
DB="${1:-aadis.db}"; OUT="${2:-backups}"; mkdir -p "$OUT"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
cp "$DB" "$OUT/aadis-$STAMP.db"
python3 -m aadis --db "$DB" report > "$OUT/report-$STAMP.json"
sha256sum "$OUT/aadis-$STAMP.db" > "$OUT/aadis-$STAMP.db.sha256"
echo "backup written to $OUT (store recovery artifact offline too)"
