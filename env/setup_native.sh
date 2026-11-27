#!/usr/bin/env bash
# Native (non-emulated) setup for the Lab 2A workspace.
#
# Tested on Ubuntu 16.04 / 18.04 / 20.04 / 22.04 and Debian 10+.  It installs
# the 32-bit runtime plus pwntools so that `python3 src/run_all.py` can spawn
# the targets directly.
set -euo pipefail

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

echo "[*] enabling i386 architecture"
$SUDO dpkg --add-architecture i386 || true
$SUDO apt-get update

echo "[*] installing 32-bit runtime + tooling"
$SUDO apt-get install -y --no-install-recommends \
    libc6:i386 libstdc++6:i386 zlib1g:i386 \
    python3 python3-pip python3-dev gcc-multilib gdb file vim less \
    netcat-openbsd git ca-certificates curl

echo "[*] installing python packages"
python3 -m pip install --user --upgrade pip
python3 -m pip install --user pwntools pyelftools capstone

echo "[*] checking a 32-bit binary runs"
if file bin/ret2text | grep -q "ELF 32-bit"; then
    echo "    bin/ret2text is a 32-bit ELF"
fi
if printf 'x\n' | ./bin/ret2text >/dev/null 2>&1; then
    echo "[!] target executed unexpectedly -- check that you are in the project root"
else
    echo "[=] target is executable (exit status $?)"
fi

echo
echo "next steps:"
echo "  python3 src/run_all.py              # run all seven exploits"
echo "  python3 src/basic/ret2text.py       # one by one (needs the bash below)"
echo "  python3 src/verify/verify_all.py    # emulated verification (optional)"
