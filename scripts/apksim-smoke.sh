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
expect "$log" "flatten-catch=caught-div0"
expect "$log" "flatten-catch-ok=ok-42"
expect "$log" "flatten-packed=packed-two"
expect "$log" "flatten-sparse=sparse-forty-two"
expect "$log" "static=static-final-secret-takya"
expect "$log" "identifier=true"
expect "$log" "recomposed-0-times"

android apksim -- input takya-compose tap 160 760 >/dev/null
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

# Same key, different code: classes.dex is replaced by the one from before Takya.
cp "$compose" "$work/patched.apk"
unprotected=samples/sample-kotlin-compose/app/build/intermediates/apk/release/packageRelease/app-release.apk
unzip -oq "$unprotected" classes.dex -d "$work"
(cd "$work" && zip -q patched.apk classes.dex)
"$build_tools/zipalign" -f -p 4 "$work/patched.apk" "$work/patched-aligned.apk"
"$build_tools/apksigner" sign --ks "$keystore" --ks-pass pass:takya-sample "$work/patched-aligned.apk" 2>/dev/null
start takya-patched "$work/patched-aligned.apk"
expect "$work/takya-patched.log" "valid=false, signatureMatches=true, dexMatches=false"
stop takya-patched

if [ "$failures" -gt 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
