#!/usr/bin/env bash
# Record a *native* demo (recommended before final submission if you have a
# Linux host).  Requires:  sudo apt install asciinema   (or use OBS / phone).
#
#   asciinema rec demo.cast -c "./tools/record_demo.sh"
#   # then convert:  asciinema cat demo.cast   or  agg demo.cast demo.mp4
#
# The script prints a short explanation for each challenge and runs the real
# exploit against the real binary, pausing so the shell prompt is visible.
set -euo pipefail
cd "$(dirname "$0")/.."

pause() { sleep "${1:-1.5}"; }
title() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; pause 1; }

title "Lab 2A demo: $(python3 -c 'import json;print(json.load(open("student.json"))["name"])' 2>/dev/null || echo student)"
printf 'arch: %s\n' "$(uname -m)"
printf 'glibc: %s\n' "$(ldd --version 2>/dev/null | head -1 || true)"
pause 2

for t in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3; do
    title "$t"
    timeout 15 python3 "src/basic/$t.py" --quiet || true
    pause 2
done

title "ret2dlresolve (advanced)"
timeout 20 python3 src/advanced/ret2dlresolve.py --quiet || true
pause 2

title "automated check"
python3 src/run_all.py
