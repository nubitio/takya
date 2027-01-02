#!/usr/bin/env bash
# Runs the protected release samples with `android apksim` (macOS, no emulator) and checks what
# only a real ART can tell: the rewritten bytecode verifies, strings decrypt, Compose recomposes,
# the JNI library loads, and a re-signed or patched APK is reported as tampered.
#
# Build first:
#   cargo build -p takya-cli
#   cargo ndk -t arm64-v8a -o samples/sample-jni/app/src/main/jniLibs build -p takya-runtime-jni --release
#   (cd samples/sample-kotlin-compose && ./gradlew :app:assembleRelease)
#   (cd samples/sample-jni && ./gradlew :app:assembleRelease)
set -euo pipefail

cd "$(dirname "$0")/.."
export ANDROID_CLI_APKSIM=1
sdk=${ANDROID_HOME:-$HOME/Library/Android/sdk}
build_tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

compose=samples/sample-kotlin-compose/app/build/outputs/apk/release/app-release.apk
jni=samples/sample-jni/app/build/outputs/apk/release/app-release.apk
keystore=samples/sample-kotlin-compose/keystore/takya-sample.jks

wait_for() { # log pattern
    for _ in $(seq 60); do
        grep -qF -- "$2" "$1" && return 0
        sleep 0.5
    done
    return 1
}

expect() { # log pattern
    if wait_for "$1" "$2"; then
        echo "  ok    $2"
    else
        echo "  FAIL  $2"
        failures=$((failures + 1))
    fi
}

start() { # instance apk
    echo "== $1"
    android apksim -- "$2" --instance "$1" --fresh --headless --timeout 90 >"$work/$1.log" 2>&1 &
    pid=$!
}

stop() { # instance
    android apksim -- ctl "$1" quit >/dev/null 2>&1 || true
    local status=0
    wait "$pid" || status=$?
    if [ "$status" -ne 0 ]; then
        echo "  FAIL  exit status $status"
        grep -E 'E AndroidRuntime: [a-z]+\.|VerifyError' "$work/$1.log" | cut -c1-600 | head -5 || true
        failures=$((failures + 1))
    fi
}

start takya-compose "$compose"
log=$work/takya-compose.log
expect "$log" "valid=true, signatureMatches=true, dexMatches=true"
expect "$log" "endpoint=https://api.takya.example/v1/sample-secret"
expect "$log" "params=literal-with-params|7|1099511627776|2.5|arg"
expect "$log" "catch=before-parse-stage/handler-literal"
expect "$log" "loop=loop-literal;loop-literal;loop-literal;"
expect "$log" "sync=synchronized-literal"
expect "$log" "unicode=ñandú 日本 🔐"
expect "$log" "surrogate=8:55357"
expect "$log" "switch=picked-second"
expect "$log" "lambda=lambda-literal(in)"
expect "$log" "enum=enum-method-literal:tier-pro-key/FREE"
expect "$log" "flatten-catch=caught-div0"
expect "$log" "flatten-catch-ok=ok-42"
expect "$log" "flatten-packed=packed-two"
expect "$log" "flatten-sparse=sparse-forty-two"
expect "$log" "static=static-final-secret-takya"
expect "$log" "identifier=true"
expect "$log" "recomposed-0-times"

# The button sits below the result lines, so it moves down whenever the sample logs a new one.
# Walk down the screen instead of tapping a fixed point (display pixels, 1080x2400 phone profile).
for y in $(seq 600 100 2300); do
    android apksim -- input takya-compose tap 300 "$y" >/dev/null
    sleep 0.5
    grep -qF -- "recomposed-1-times" "$log" && break
done
expect "$log" "recomposed-1-times"
stop takya-compose

start takya-jni "$jni"
log=$work/takya-jni.log
expect "$log" "nativeAvailable=true"
expect "$log" "ctMatch=true"
expect "$log" "libraryTamper=false"
expect "$log" "vault=jni-native-vault-secret"
expect "$log" "callback TakyaIntegrityResult{valid=true"
stop takya-jni

# Someone else's key.
keytool -genkeypair -keystore "$work/other.jks" -storepass other-key -keypass other-key -alias other \
    -keyalg RSA -keysize 2048 -validity 30 -dname CN=other >/dev/null 2>&1
for sample in compose jni; do
    cp "${!sample}" "$work/resigned.apk"
    "$build_tools/apksigner" sign --ks "$work/other.jks" --ks-pass pass:other-key "$work/resigned.apk" 2>/dev/null
    start "takya-resigned-$sample" "$work/resigned.apk"
    expect "$work/takya-resigned-$sample.log" "valid=false, signatureMatches=false, dexMatches=true"
    stop "takya-resigned-$sample"
done

# Same key, extra code: the DEX from before Takya is added as classes2.dex. The pin in classes.dex
# stays in place, so only the DEX hashes can give it away. Replacing classes.dex would also drop the pin.
cp "$compose" "$work/patched.apk"
unprotected=samples/sample-kotlin-compose/app/build/intermediates/apk/release/packageRelease/app-release.apk
unzip -oq "$unprotected" classes.dex -d "$work"
mv "$work/classes.dex" "$work/classes2.dex"
(cd "$work" && zip -q patched.apk classes2.dex)
"$build_tools/zipalign" -f -P 16 4 "$work/patched.apk" "$work/patched-aligned.apk"
"$build_tools/apksigner" sign --ks "$keystore" --ks-pass pass:takya-sample "$work/patched-aligned.apk" 2>/dev/null
start takya-patched "$work/patched-aligned.apk"
expect "$work/takya-patched.log" "valid=false, signatureMatches=true, dexMatches=false"
stop takya-patched

# Repackaged: a manifest rewritten to agree with the attacker's certificate, then re-signed.
# The certificate pinned in the DEX must still give it away.
theirs=$(keytool -list -v -keystore "$work/other.jks" -storepass other-key -alias other |
    awk '/SHA256:/ {gsub(":", "", $2); print tolower($2)}')
cp "$compose" "$work/forged.apk"
mkdir -p "$work/forged/assets"
unzip -p "$compose" assets/takya-integrity.json |
    sed "s/7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91/$theirs/" \
        >"$work/forged/assets/takya-integrity.json"
(cd "$work/forged" && zip -q ../forged.apk assets/takya-integrity.json)
"$build_tools/zipalign" -f -P 16 4 "$work/forged.apk" "$work/forged-aligned.apk"
"$build_tools/apksigner" sign --ks "$work/other.jks" --ks-pass pass:other-key "$work/forged-aligned.apk" 2>/dev/null
start takya-forged "$work/forged-aligned.apk"
expect "$work/takya-forged.log" "valid=false, signatureMatches=false"
stop takya-forged

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
