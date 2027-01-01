#!/usr/bin/env bash
# Build takya-ios-core for device + simulator and wrap it as an XCFramework.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${ROOT}/ios/Frameworks/TakyaIOSCore.xcframework"
HEADER_DIR="${ROOT}/ios/include"
BUILD_DIR="${ROOT}/target/takya-ios-xcframework"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "XCFramework builds require macOS and Xcode." >&2
  exit 1
fi

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"

rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

mkdir -p "${BUILD_DIR}"
for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
  cargo build -p takya-ios-core --release --target "${target}" --manifest-path "${ROOT}/Cargo.toml"
done

DEVICE_LIB="${ROOT}/target/aarch64-apple-ios/release/libtakya_ios_core.a"
SIM_ARM_LIB="${ROOT}/target/aarch64-apple-ios-sim/release/libtakya_ios_core.a"
SIM_X86_LIB="${ROOT}/target/x86_64-apple-ios/release/libtakya_ios_core.a"
SIM_FAT="${BUILD_DIR}/libtakya_ios_core_sim.a"

lipo -create "${SIM_ARM_LIB}" "${SIM_X86_LIB}" -output "${SIM_FAT}"

rm -rf "${OUT}"
mkdir -p "${ROOT}/ios/Frameworks"
xcodebuild -create-xcframework \
  -library "${DEVICE_LIB}" -headers "${HEADER_DIR}" \
  -library "${SIM_FAT}" -headers "${HEADER_DIR}" \
  -output "${OUT}"

echo "Wrote ${OUT}"
