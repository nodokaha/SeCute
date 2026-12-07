#!/bin/sh
# secute-rev entrypoint: analyze the mounted target once and
# export the analysis bundle. The target is only read (mounted
# read-only at /target/input); the bundle goes to /out.
set -eu

# The harness runs this container as the host user's uid, which
# has no passwd entry here; Ghidra derives its settings directory
# from the JVM's user.home, so point it at the writable tmpfs
# instead of the (read-only, wrong-owned) passwd home.
export GHIDRA_HEADLESS_JAVA_OPTIONS="-Duser.home=/tmp"

TARGET_SHA="$(sha256sum /target/input | cut -d' ' -f1)"
mkdir -p /tmp/proj /out

exec analyzeHeadless /tmp/proj secute-rev \
    -import /target/input \
    -scriptPath /opt/secute \
    -postScript ExportBundle.java /out/bundle.json "$TARGET_SHA" \
    -deleteProject \
    -log /out/ghidra.log
