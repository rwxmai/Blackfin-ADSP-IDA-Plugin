#!/bin/sh
# Package the matching build and its source without local test outputs.
set -eu
cd "$(dirname "$0")"
case "${1:-}" in
  930) version=9.3 ;;
  950) version=9.5 ;;
  *) echo 'Usage: sh package.sh 930|950' >&2; exit 1 ;;
esac
out="$PWD/build/Blackfin-ADSP-IDA-Plugin-$version-macos-arm64.zip"
codesign --verify --strict "build/$1/procs/blackfin.dylib"
(
  cd "build/$1"
  zip -q - procs/blackfin.dylib loaders/bf561_ldr.py cfg/blackfin.cfg plugins/blackfin_pseudo.py
) > "$out"
zip -q "$out" LICENSE README.md BUILD.md build.sh package.sh src/*.h src/*.cpp src/*.inc tests/*.py
unzip -tq "$out"
