#!/usr/bin/env bash
# MoltRadar 6h refresh: scan -> store -> atomic publish to the path Hono serves.
#
# RADAR_STORE here MUST equal the RADAR_STORE in the Hono service unit, or Hono
# silently serves a stale store. Set it in both the cron/timer env and the Hono unit.
#
# crontab:  0 */6 * * *  RADAR_STORE=/srv/moltguard/data/radar_store.json /srv/moltguard/moltradar-cron.sh >> /var/log/moltradar.log 2>&1
set -euo pipefail
cd "$(dirname "$0")"

RADAR_STORE="${RADAR_STORE:-$PWD/data/radar_store.json}"
dest_dir="$(dirname "$RADAR_STORE")"
mkdir -p "$dest_dir"

tmp=""
trap '[ -n "$tmp" ] && rm -f "$tmp"' EXIT   # never leak a hidden temp on kill

python3 moltradar_scan.py            # -> active_wallets.json (cwd)
python3 moltradar_store_writer.py    # -> radar_store.json    (cwd)

# sanity gate: don't overwrite a good store with a drastically thinner or empty one;
# a non-zero exit ends the run here and the live store stays
python3 moltradar_gate.py radar_store.json "$RADAR_STORE"

# atomic publish: temp in the SAME dir (same fs), readable perms, then mv over live
tmp="$(mktemp "$dest_dir/.radar_store.XXXXXX")"
cp -f radar_store.json "$tmp"
chmod 0644 "$tmp"                    # mktemp is 0600; store must be readable by the Hono user
mv -f "$tmp" "$RADAR_STORE"
tmp=""
echo "$(date -u +%FT%TZ) published $RADAR_STORE"
