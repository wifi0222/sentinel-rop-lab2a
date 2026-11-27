#!/usr/bin/env bash
# Guided interactive demo: run every exploit and leave a real shell for
# screenshots / screen recording.
#
#   1) start the recorder (Ubuntu 22.04: Ctrl+Alt+Shift+R, saves to ~/Videos)
#   2) bash tools/demo_walkthrough.sh
#   3) at each shell type:   id; echo PWNED_<case>
#      take a screenshot:   gnome-screenshot -f evidence/screens/real/<case>.png
#      then type:           exit
#
# Screenshots land in evidence/screens/real/ and are picked up automatically by
# tools/build_report.py (they replace the rendered terminal images).
set -uo pipefail
cd "$(dirname "$0")/.."

export TERM="${TERM:-xterm}"
export LAB2_LOADER="$PWD/bin/ld-linux.so.2"
export LAB2_LIBDIR="$PWD/bin"
export LAB2_LOADER64="$PWD/bin/amd64/ld-linux-x86-64.so.2"
export LAB2_LIBDIR64="$PWD/bin/amd64"
mkdir -p evidence/screens/real

pause() { read -r -p "$1" _ || true; }

run_case() {
    local name="$1" script="$2" marker="$3"
    printf '\n\033[1;36m================ %s ================\033[0m\n' "$name"
    printf '  拿到 shell 后输入 :  id; echo %s\n' "$marker"
    printf '  截图             :  gnome-screenshot -f evidence/screens/real/%s.png\n' "$name"
    printf '  返回             :  exit\n'
    pause "  按回车运行 $name ..."
    python3 "$script"
    pause "  $name 结束，按回车继续 ..."
}

printf '\n提示：先按 Ctrl+Alt+Shift+R 开始录屏（Ubuntu 22.04 自带），结束后再按一次停止。\n\n'
pause "准备好了按回车开始 ..."

run_case ret2text            src/basic/ret2text.py              PWNED_ret2text
run_case ret2shellcode       src/basic/ret2shellcode.py         PWNED_ret2shellcode
run_case ret2syscall         src/basic/ret2syscall.py           PWNED_ret2syscall
run_case ret2libc1           src/basic/ret2libc1.py             PWNED_ret2libc1
run_case ret2libc2           src/basic/ret2libc2.py             PWNED_ret2libc2
run_case ret2libc3           src/basic/ret2libc3.py             PWNED_ret2libc3
run_case ret2dlresolve       src/advanced/ret2dlresolve.py       PWNED_ret2dlresolve
run_case ret2dlresolve_manual src/advanced/ret2dlresolve_manual.py PWNED_ret2dlresolve_manual
run_case srop                src/advanced/srop.py                PWNED_srop
run_case ret2csu             src/advanced/ret2csu.py             PWNED_ret2csu

printf '\n全部结束。截图在 evidence/screens/real/，录屏在 ~/Videos/。\n'
