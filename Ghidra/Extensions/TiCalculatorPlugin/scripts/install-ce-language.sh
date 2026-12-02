#!/bin/sh
# Install the optional eZ80 processor beside this extension's data files.
set -eu
module=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
languages="$module/data/languages"
revision=fbbc44d7b27b61835530ef03c5396634089d7a09
mkdir -p "$languages"
if [ -e "$languages/ez80" ]; then
    echo "$languages/ez80 already exists" >&2
    exit 1
fi
stage=$(mktemp -d "$languages/.ce-install.XXXXXX")
trap 'rm -rf "$stage"' EXIT
for suffix in cspec pspec slaspec ldefs; do
    curl -fsSL "https://raw.githubusercontent.com/rpitasky/ez80-ghidra-extension/$revision/ez80.$suffix" \
        -o "$stage/ez80.$suffix"
done
mv "$stage" "$languages/ez80"
