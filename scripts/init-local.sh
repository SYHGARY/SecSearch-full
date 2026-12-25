#!/usr/bin/env bash
set -euo pipefail
project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$project_dir"
umask 077
mkdir -p secrets state
if [[ -e secrets/kek.key ]]; then
    printf 'Existing KEK preserved.\n'
else
    # Noclobber protects an existing key, even when two initializers race.
    (set -o noclobber; openssl rand -hex 16 > secrets/kek.key)
    printf 'Created secrets/kek.key; back it up together with your database.\n'
fi
chmod 700 secrets state
chmod 600 secrets/kek.key
if [[ ! -e .env ]]; then cp .env.example .env; fi
printf 'Fill passwords and local uid/gid in .env, then follow README.md.\n'
