#!/bin/sh
# Restore: verify checksum, then replace db. Usage: scripts/restore.sh <backup.db> [db]
set -eu
SRC="$1"; DB="${2:-aadis.db}"
sha256sum -c "$SRC.sha256"
cp "$SRC" "$DB"
python3 -m aadis --db "$DB" report
echo "restored $DB from $SRC"
