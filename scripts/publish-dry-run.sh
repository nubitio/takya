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

echo "publish.yml must publish every publishable crate, dependencies first."
cargo metadata --locked --format-version 1 --no-deps | python3 -c '
import json, re, sys

workflow = open(".github/workflows/publish.yml").read()
loops = re.findall(r"^\s*for crate in ([^;]+);", workflow, re.M)
if len(loops) != 1:
    sys.exit("expected one `for crate in ...;` publish loop in publish.yml, found %d" % len(loops))
order = loops[0].split()

packages = json.load(sys.stdin)["packages"]
publishable = {p["name"] for p in packages if p["publish"] != []}
# Dev-dependencies are not needed on crates.io to publish a crate.
needs = {
    p["name"]: {d["name"] for d in p["dependencies"] if d.get("kind") != "dev"} & publishable
    for p in packages
    if p["name"] in publishable
}

problems = []
if len(order) != len(set(order)):
    problems.append("a crate is listed twice")
for name in sorted(publishable - set(order)):
    problems.append(name + " is publishable and is not in the list (or set publish = false)")
for name in sorted(set(order) - publishable):
    problems.append(name + " is in the list and is not a publishable workspace crate")
for index, name in enumerate(order):
    for dep in sorted(needs.get(name, set()) - set(order[:index])):
        problems.append(name + " is published before its dependency " + dep)
if problems:
    sys.exit("publish.yml crate order: " + "; ".join(problems))
'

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
