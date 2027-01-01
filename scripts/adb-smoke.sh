#!/usr/bin/env bash
# Install a protected sample APK on a connected device/emulator (adb), launch it, and assert from
# logcat that the rewritten bytecode verified and the encrypted strings decrypted on real ART.
# Used by the CI `device` job; run it locally against an emulator with:
#   scripts/adb-smoke.sh samples/sample-kotlin-compose/app/build/outputs/apk/release/app-release.apk
set -euo pipefail

apk=${1:?usage: adb-smoke.sh app-release.apk}
pkg=io.nubit.takya.sample
activity=$pkg/.MainActivity
markers=(
    "valid=true, signatureMatches=true, dexMatches=true"
    "endpoint=https://api.takya.example/v1/sample-secret"
    "params=literal-with-params|7|1099511627776|2.5|arg"
    "catch=before-parse-stage/handler-literal"
    "loop=loop-literal;loop-literal;loop-literal;"
    "unicode=ñandú 日本 🔐"
    "surrogate=8:55357"
    "switch=picked-second"
    "lambda=lambda-literal(in)"
    "enum=enum-method-literal:tier-pro-key/FREE"
    "flatten-catch=caught-div0"
    "flatten-catch-ok=ok-42"
    "flatten-packed=packed-two"
    "flatten-sparse=sparse-forty-two"
    "static=static-final-secret-takya"
    "mba=43"
    "hidden=5"
    "identifier=true"
    "asset=takya-asset-ok"
    "recomposed-0-times"
)

adb install -r -g "$apk"
adb logcat -c
adb shell am start -W -n "$activity" >/dev/null
# The activity logs everything in onCreate; give ART time to verify and the first frame to draw.
sleep 8
log=$(adb logcat -d -s TakyaSample:I '*:S')

status=0
# A VerifyError would abort the launch before any marker is logged.
if adb logcat -d '*:E' | grep -q 'VerifyError'; then
    echo "  FAIL  ART reported a VerifyError"
    status=1
fi
for marker in "${markers[@]}"; do
    if grep -qF -- "$marker" <<<"$log"; then
        echo "  ok    $marker"
    else
        echo "  FAIL  $marker"
        status=1
    fi
done
exit $status
