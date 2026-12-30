#!/bin/bash
# Runs the test of the real window on Linux, under Wine, in seconds and for free.
# It does not replace the check on Windows, and the pictures it takes stay black.
# Under Wine the test leaves out its checks of the log, which refuses Wine.
#
#   scripts/wine-test.sh [options for the test program]
#
# Needs wine, xvfb, gcc-mingw-w64-x86-64, python3-fonttools, fonts-noto-cjk,
# fonts-liberation, fonts-dejavu, and `rustup target add x86_64-pc-windows-gnu`.
# Everything it makes is below .work/ and target/.
set -euo pipefail
script=$(cd -- "$(dirname -- "$0")" && pwd -P)/$(basename -- "$0")
cd -- "$(dirname -- "$script")/.."
target=x86_64-pc-windows-gnu
prefix=$PWD/.work/wine-prefix
wine=$(command -v wine64 || echo /usr/lib/wine/wine64)
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
# Wine crashes with some of the variables of a build machine.
clean() {
    env -i HOME="$HOME" PATH=/usr/bin:/bin DISPLAY="${DISPLAY:-}" XAUTHORITY="${XAUTHORITY:-}" \
        WINEPREFIX="$prefix" WINEDEBUG="${WINEDEBUG:--all}" WINEDLLOVERRIDES="mscoree,mshtml=" "$@"
}

if [ "${1:-}" = --inside ]; then
    shift
    clean "$wine" "$@"
    exit
fi

fonts=$prefix/drive_c/windows/Fonts
if [[ ! -e "$prefix/.fonts-ready" || ! -s "$fonts/msjh.otf" || ! -s "$fonts/segoeui.ttf" || ! -s "$fonts/consola.ttf" ]]; then
    mkdir -p "$prefix"
    clean "$wine" wineboot -i
    python3 - "$prefix/drive_c/windows/Fonts" <<'PY'
# The fonts the program asks for by name, from free ones.
import subprocess, sys
from fontTools.ttLib import TTCollection, TTFont

for name, wanted, file in [
    ("Liberation Sans", "Segoe UI", "segoeui.ttf"),
    ("DejaVu Sans Mono", "Consolas", "consola.ttf"),
    ("Noto Sans CJK TC", "Microsoft JhengHei UI", "msjh.otf"),
]:
    found = subprocess.check_output(["fc-match", "-f", "%{file}\n%{index}", name], text=True)
    source, index = found.split("\n")
    is_ttc = source.endswith(".ttc")
    font = TTCollection(source).fonts[int(index)] if is_ttc else TTFont(source)
    for record in font["name"].names:
        if record.nameID in (1, 4, 16):
            record.string = wanted
    font.save(f"{sys.argv[1]}/{file}")
PY
    key='HKLM\Software\Microsoft\Windows NT\CurrentVersion\Fonts'
    for font in "Segoe UI=segoeui.ttf" "Consolas=consola.ttf" "Microsoft JhengHei UI=msjh.otf"; do
        clean "$wine" reg add "$key" /v "${font%=*} (TrueType)" /d "${font#*=}" /f
    done
    touch "$prefix/.fonts-ready"
fi
# What still runs from the setup has no screen, and new windows would join it.
server=$(command -v wineserver64 || command -v wineserver || echo /usr/lib/wine/wineserver64)
if [ ! -x "$server" ]; then
    echo "Wine server not found" >&2
    exit 1
fi
clean "$server" -k || { status=$?; [ "$status" = 1 ] || exit "$status"; }
clean timeout 30 "$server" -w

cargo test --locked --target $target -p fast-vault --test frame --no-run
exe=$(cargo test --locked --target $target -p fast-vault --test frame --no-run 2>&1 |
    grep -o 'target/[^)]*\.exe')
timeout 300 xvfb-run -a -s "-screen 0 1280x900x24" "$script" --inside "$exe" "$@"
