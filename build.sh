#!/bin/sh
# Build the Spicy analyzer into build/nfs4det.hlto.
# zkg (plugin_dir = build) copies it into Zeek's plugin directory, and Zeek loads every .hlto it
# finds on its plugin path at startup, so the scripts don't need to @load it. Without zkg, point
# ZEEK_PLUGIN_PATH at build/ (see README).
# Usage: ./build.sh [spicyz]   (default: spicyz on PATH). Used by zkg (build_command) and tests/Makefile.
set -e
cd "$(dirname "$0")"
SPICYZ=${1:-spicyz}
mkdir -p build
"$SPICYZ" -o build/nfs4det.hlto analyzer/nfs4det.spicy analyzer/nfs4det.evt
echo "built $(pwd -L)/build/nfs4det.hlto"
