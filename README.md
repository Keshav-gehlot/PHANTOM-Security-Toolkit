# PHANTOM Security Toolkit

A modular C/C++ offensive/defensive security toolkit built from scratch on Windows using **MinGW-w64**.

## Modules
1. Network Scanner
2. Packet Sniffer
3. Password Tools
4. Vulnerability Scanner
5. Crypto Tools
6. Steganography
7. File Integrity Monitor
8. Keylogger
9. Reverse Shell
10. Forensics / Log Analyzer
11. Wi-Fi Scanner
12. Process Inspector

## Authorised-scope guardrails

The Linux tools `phantom-scan` and `phantom-arp` check their targets before
sending anything. Non-public addresses (loopback, RFC1918, link-local, CGNAT)
are allowed by default; `--scope FILE` restricts them to an explicit CIDR
allowlist; public addresses are refused unless `--authorised-scope` is given.
Each run logs the scope it used. See `phantom-toolkit/phantom-toolkit/README.md`
for examples.

## Build
```cmd
cmake -B build -S . -GNinja -DCMAKE_TOOLCHAIN_FILE=[path-to-vcpkg]/scripts/buildsystems/vcpkg.cmake
cmake --build build
```

On Windows, install MinGW-w64, CMake, and Ninja, then install OpenSSL with
vcpkg's `x64-mingw-dynamic` triplet before configuring:

```powershell
Push-Location $env:TEMP
vcpkg install openssl:x64-mingw-dynamic
Pop-Location
cmake -S . -B build -G Ninja `
  -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-mingw-dynamic `
  -DVCPKG_MANIFEST_MODE=OFF
cmake --build build --parallel
```

The `windows-build` GitHub Actions workflow runs this configuration on
`windows-latest`. It builds the CMake desktop application; the Linux tools
under `phantom-toolkit/phantom-toolkit/` remain covered by `linux-tools`.
