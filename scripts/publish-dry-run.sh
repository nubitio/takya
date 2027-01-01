#!/usr/bin/env bash
# Cheap packaging checks. Does not upload to crates.io.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "takya-runtime-jni must stay unpublished (ships inside the AAR)."
publish_field=$(cargo metadata --locked --format-version 1 --no-deps \
  | python3 -c 'import json,sys; pkgs=json.load(sys.stdin)["packages"];
print(next(p["publish"] for p in pkgs if p["name"]=="takya-runtime-jni"))')
if [ "$publish_field" != "[]" ]; then
  echo "takya-runtime-jni is publishable; set publish = false" >&2
  exit 1
fi

echo "takya-ios-core must stay unpublished (ships inside the XCFramework)."
ios_publish=$(cargo metadata --locked --format-version 1 --no-deps \
  | python3 -c 'import json,sys; pkgs=json.load(sys.stdin)["packages"];
print(next(p["publish"] for p in pkgs if p["name"]=="takya-ios-core"))')
if [ "$ios_publish" != "[]" ]; then
  echo "takya-ios-core is publishable; set publish = false" >&2
  exit 1
fi

python3 - <<'PY'
import tomllib, pathlib, sys
root = tomllib.loads(pathlib.Path("Cargo.toml").read_text())
missing = []
for name, spec in root["workspace"]["dependencies"].items():
    if name.startswith("takya-") and (not isinstance(spec, dict) or "version" not in spec):
        missing.append(name)
if missing:
    sys.exit("workspace dependency missing version (needed for crates.io): " + ", ".join(missing))
PY

# Leaf crates (no unpublished Takya dependencies) can dry-run against crates.io.
for crate in takya-dex takya-mapping takya-res takya-attestation takya-app-attest; do
  cargo publish --dry-run -p "$crate" --locked
done

# Dependent crates cannot be packaged until their Takya dependencies exist on crates.io.
# `cargo package --list` still checks that the crate metadata and file list are coherent.
# takya-vm depends on takya-dex when the default `translate` feature is on.
for crate in takya-vm takya-passes takya-integrity takya-cli; do
  cargo package -p "$crate" --locked --list >/dev/null
done
