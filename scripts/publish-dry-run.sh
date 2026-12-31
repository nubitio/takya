#!/usr/bin/env bash
# Cheap packaging checks. Does not upload to crates.io.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "takya-runtime-jni must stay unpublished (ships inside the AAR)."
if cargo publish --dry-run -p takya-runtime-jni --locked --offline --allow-dirty >/tmp/takya-jni-publish.log 2>&1; then
  echo "takya-runtime-jni is publishable; set publish = false" >&2
  exit 1
fi
if ! grep -q 'publish = false' runtime/takya-runtime-jni/Cargo.toml; then
  echo "runtime/takya-runtime-jni/Cargo.toml is missing publish = false" >&2
  cat /tmp/takya-jni-publish.log >&2
  exit 1
fi

# Leaf crates (no unpublished Takya dependencies) can dry-run against crates.io.
for crate in takya-dex takya-mapping takya-res takya-attestation; do
  cargo publish --dry-run -p "$crate" --locked
done

# Dependent crates cannot dry-run until their Takya dependencies exist on crates.io.
# `cargo package` still checks metadata, rewrites path deps to version deps, and builds the tarball.
for crate in takya-passes takya-integrity takya-cli; do
  cargo package -p "$crate" --locked --no-verify
done
