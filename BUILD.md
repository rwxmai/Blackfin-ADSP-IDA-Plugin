# Building on Apple Silicon

Use Xcode command line tools and the matching SDK source tree. The build compiles the checked-in sources directly and ad-hoc signs the arm64 module.

```sh
SDK_ROOT=/path/to/ida-sdk/src sh build.sh
sh package.sh 950  # use 930 for IDA 9.3
```

For SDK 9.3, also set `IDA_DIR` to the directory containing the matching libida.dylib, normally `/Applications/IDA Professional 9.3.app/Contents/MacOS`.

## Checks

Run from this directory after installing into a test profile. Set IDAT to the path of the IDA batch executable. Use an empty output directory for firmware tests. The firmware is optional and excluded from the package.

```sh
python3 tests/test_loader.py
python3 tests/test_pseudo.py
"$IDAT" -A -t -pBlackfin -S"$PWD/tests/ida_smoke.py"
export BF561_IMAGE=/path/to/2.024/BF.bin
python3 tests/test_loader.py
mkdir -p build/check
"$IDAT" -A -c -o"$PWD/build/check/m8.i64" -S"$PWD/tests/ida_firmware.py" "$BF561_IMAGE"
"$IDAT" -A -S"$PWD/tests/ida_pseudo.py" "$PWD/build/check/m8.i64"
"$IDAT" -A -S"$PWD/tests/benchmark.py" "$PWD/build/check/m8.i64"
```

The 9.5 build was linked against the official SDK stub and signature-checked. Runtime tests used IDA 9.3. Smoke tests exercise 65,536 first halfwords and 20,000 seeded sequences. The M8 test verifies mapped bytes and both core targets. The complete 49,396-instruction listing matched the original port byte for byte.

Analysis skips display formatting. Emulation reuses decoded operands. The decoder no longer tracks speculative register values, and the loader checks the header before reading a whole file. On this Mac, the median of 11 timed IDAPython decode passes after one warm-up went from 17.90 ms to 9.83 ms. This measures repeated decoding of the M8 database only.
