#!/usr/bin/env bash
# Retention for backups written by backup.sh.
#
#   scripts/backup/prune.sh --dir DIR --keep-days N [--keep-min M] [--apply]
#
# Deletes phishguard-*.tar.gpg files (and their .sha256) older than N days,
# but never the M newest (default 7), so a stalled backup job can never prune
# its way to zero. Dry run unless --apply. Only touches files whose names
# backup.sh produces; the age comes from the UTC time in the name, not from
# file timestamps (which copies and restores change).
set -euo pipefail

usage() { echo "usage: $0 --dir DIR --keep-days N [--keep-min M] [--apply]" >&2; exit 2; }
dir="" keep_days="" keep_min=7 apply=0
while [ $# -gt 0 ]; do
    case "$1" in
        --dir) dir="${2:-}"; shift 2 ;;
        --keep-days) keep_days="${2:-}"; shift 2 ;;
        --keep-min) keep_min="${2:-}"; shift 2 ;;
        --apply) apply=1; shift ;;
        *) usage ;;
    esac
done
[ -d "$dir" ] || usage
case "$keep_days" in ''|*[!0-9]*) usage ;; esac
case "$keep_min" in ''|*[!0-9]*) usage ;; esac
[ "$keep_min" -ge 1 ] || { echo "--keep-min must be at least 1" >&2; exit 2; }

cutoff="$(date -u -d "-$keep_days days" +%Y%m%dT%H%M%SZ)"
# Newest first. The fixed-width UTC stamp sorts chronologically.
mapfile -t backups < <(find "$dir" -maxdepth 1 -type f -name 'phishguard-[0-9]*T[0-9]*Z.tar.gpg' -printf '%f\n' | sort -r)
kept=0 deleted=0
for name in "${backups[@]}"; do
    stamp="${name#phishguard-}"; stamp="${stamp%.tar.gpg}"
    if [ "$kept" -lt "$keep_min" ] || [[ "$stamp" > "$cutoff" ]] || [ "$stamp" = "$cutoff" ]; then
        kept=$((kept + 1)); echo "keep    $name"; continue
    fi
    deleted=$((deleted + 1))
    if [ "$apply" -eq 1 ]; then
        rm -f -- "$dir/$name" "$dir/$name.sha256"; echo "deleted $name"
    else
        echo "would delete $name"
    fi
done
echo "prune: kept $kept, $([ "$apply" -eq 1 ] && echo deleted || echo 'would delete') $deleted (older than $keep_days days, at least $keep_min kept)"
