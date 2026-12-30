#!/bin/sh
set -eu

export GHIDRA_HEADLESS_JAVA_OPTIONS="-Duser.home=/tmp"

TARGET_SHA="$(sha256sum /target/input | cut -d' ' -f1)"
mkdir -p /tmp/proj /out

exec analyzeHeadless /tmp/proj secute-rev \
    -import /target/input \
    -scriptPath /opt/secute \
    -postScript ExportBundle.java /out/bundle.json "$TARGET_SHA" \
    -deleteProject \
    -log /out/ghidra.log
