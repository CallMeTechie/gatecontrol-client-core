#!/usr/bin/env bash
# gc-files-helper.exe (files-helper/): Dateien lesen und speichern mit den Rechten der angemeldeten Person.
#
#   scripts/build-files-helper.sh <ZIELORDNER> [weitere Argumente für cargo build]
#
# Beide Apps bauen sie so aus dem gepinnten Core, dann passen exe und Dienst (src/services/user-files.js) zusammen, und legen
# sie über extraResources nach resources\files-helper\.
# Mit fester C-Laufzeit: Der Starter sucht Bibliotheken nur im Systemordner (files-helper/build.rs), dort fehlt
# vcruntime140.dll auf manchen PCs.
set -euo pipefail
OUT="${1:?Zielordner fehlt}"
shift
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
cd "$(dirname "${BASH_SOURCE[0]}")/../files-helper"
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" cargo build --release --locked "$@"
cp "target/release/gc-files-helper.exe" "$OUT/"
"$OUT/gc-files-helper.exe" --version
