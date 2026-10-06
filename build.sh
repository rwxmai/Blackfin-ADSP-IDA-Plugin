#!/bin/sh
set -eu
: "${SDK_ROOT:?Set SDK_ROOT to the IDA SDK src directory}"
sdk=$(cd "$SDK_ROOT" && pwd)
cd "$(dirname "$0")"
version=$(awk '$2 == "IDA_SDK_VERSION" {print $3; exit}' "$sdk/include/pro.h")
case "$version" in 930|940|950) ;; *) echo "Unexpected SDK version: $version" >&2; exit 1;; esac
lib=${IDA_DIR:-"$sdk/lib/arm64_mac_64"}
out="build/$version"
mkdir -p "$out/plugins" "$out/procs" "$out/loaders" "$out/cfg"
clang++ -std=c++17 -arch arm64 -dynamiclib -O2 \
  -D__MAC__ -D__EA64__ -D__IDP__ -fvisibility=hidden \
  -isystem "$sdk/include" -isystem "$sdk/module" \
  -Wl,-install_name,@rpath/blackfin.dylib src/module.cpp src/bfin-dis.cpp \
  -L"$lib" -lida -Wl,-rpath,@executable_path -o "$out/procs/blackfin.dylib"
codesign --force --sign - "$out/procs/blackfin.dylib"
cp loaders/bf561_ldr.py "$out/loaders/"
cp cfg/blackfin.cfg "$out/cfg/"
cp plugins/blackfin_pseudo.py "$out/plugins/"
