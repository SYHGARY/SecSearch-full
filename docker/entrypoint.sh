#!/usr/bin/env bash
set -euo pipefail
export KEK_FILE="${KEK_FILE:-/etc/secsearch/kek.key}"
if [[ ! -r "$KEK_FILE" || ! -f "$KEK_FILE" ]]; then
    printf 'KEK file is missing or unreadable: %s\n' "$KEK_FILE" >&2
    exit 1
fi
key_hex=$(tr -d '[:space:]' < "$KEK_FILE")
if [[ ! "$key_hex" =~ ^[[:xdigit:]]{32}$ ]]; then
    printf 'KEK must contain exactly 32 hexadecimal characters.\n' >&2
    exit 1
fi
unset key_hex
state_dir="${SECSEARCH_STATE_DIR:-/app/state}"
if [[ ! -d "$state_dir" || ! -w "$state_dir" ]]; then
    printf 'State directory is not writable: %s\n' "$state_dir" >&2
    exit 1
fi
cd "$state_dir"
# The program reads environment variables itself; stdin remains the user's terminal.
exec "$@"
