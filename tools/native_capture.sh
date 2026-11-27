#!/usr/bin/env bash
# Record a native run on a real Linux host (VM, Docker or bare metal).
#
#   bash tools/native_capture.sh              # script(1) typescript
#   REC=asciinema bash tools/native_capture.sh # asciinema cast
#
# The artefact is self-contained: it contains the exact commands, the real
# exploit output and the PASS/FAIL summary, so it can be converted into the
# demo video with tools/cast_to_video.py.
set -uo pipefail
cd "$(dirname "$0")/.."

mkdir -p evidence/native
STAMP=$(date +%Y%m%d-%H%M%S)
LOG="evidence/native/session-$STAMP.log"

# The VM may be Ubuntu 22.04 (glibc 2.35): run the targets with the bundled
# 2.23 loader so the ret2libc offsets match the analysis environment.
export LAB2_LOADER="$PWD/bin/ld-linux.so.2"
export LAB2_LIBDIR="$PWD/bin"
export LAB2_LOADER64="$PWD/bin/amd64/ld-linux-x86-64.so.2"
export LAB2_LIBDIR64="$PWD/bin/amd64"

echo "[*] recording native run to $LOG"
if [ "${REC:-}" = "asciinema" ] && command -v asciinema >/dev/null 2>&1; then
    asciinema rec --idle-time-limit 2 "evidence/native/session-$STAMP.cast" \
        -c "python3 src/run_all.py"
else
    script -q -e -c "python3 src/run_all.py; python3 src/verify/verify_libc.py" "$LOG"
fi

echo
echo "[=] done. next:"
echo "    python tools/cast_to_video.py evidence/native/session-*.cast -o docs/play_native.mp4"
echo "    # or, for the plain typescript:"
echo "    python tools/cast_to_video.py $LOG --plain -o docs/play_native.mp4"
