#!/bin/sh
# secute-rev entrypoint: analyze the mounted target once and
# export the analysis bundle. The target is only read (mounted
# read-only at /target/input); the bundle goes to /out.
set -eu

TARGET_SHA="$(sha256sum /target/input | cut -d' ' -f1)"
mkdir -p /tmp/proj /out

exec analyzeHeadless /tmp/proj secute-rev \
    -import /target/input \
    -scriptPath /opt/secute \
    -postScript ExportBundle.java /out/bundle.json "$TARGET_SHA" \
    -deleteProject \
    -log /out/ghidra.log
