#!/usr/bin/env bash
# Install a protected sample APK on a connected device/emulator (adb), launch it, and assert from
# logcat that the rewritten bytecode verified and the encrypted strings decrypted on real ART.
# Used by the CI `device` job; run it locally against an emulator with:
#   scripts/adb-smoke.sh samples/sample-kotlin-compose/app/build/outputs/apk/release/app-release.apk
#
# Virtualization and class encryption run in libtakya_runtime_jni.so. When the APK packages it,
# the smoke also asserts their results; build it into the sample first with:
#   cargo ndk -t arm64-v8a -o samples/sample-kotlin-compose/app/src/main/jniLibs \
#     build -p takya-runtime-jni --release
# TAKYA_SMOKE_REQUIRE_NATIVE=1 fails the smoke when the library is missing, and then the second
# argument, the protect report, is required: a `vm-*` line is also right when R8 removed the
# annotated method and the plain Java ran, so only the report says that the VM was used.
#
# TAKYA_SMOKE_TAMPERED=1 is for the sample built with -PtakyaSampleTampered: its pinned
# certificate is not the one that signs it and the policy is fail_fast, as in a repackaged app.
# The smoke then asserts one thing, that the integrity check and the probes stop it.
#
# The sample built with -PtakyaSampleStrict is the sample as it is under fail_fast, and is
# checked like the sample as it is: a probe that stops an app nobody touched costs it a line.
set -euo pipefail

apk=${1:?usage: adb-smoke.sh app-release.apk [takya-report.json]}
report=${2:-}
pkg=io.nubit.takya.sample
activity=$pkg/.MainActivity
markers=(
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
    "probe=passed"
    "probe-expected=passed"
)
native_markers=(
    "vm-add=42"
    "vm-mix=2"
    "vm-switch=30"
    "vm-div=42"
    "vm-obj=takya-vm"
    "vm-arr=9"
    "vm-field=10"
    "vm-npe=-1"
    "vm-literal=virtualized-literal"
    "vm-nested=42"
    "vm-bool=2"
    "vm-narrow=-238"
    "vm-arrays=1533"
    "vm-fields=-936"
    "vm-caught=-7"
    "vm-thrown=NumberFormatException"
    "vm-private=true"
    "encrypted=takya-class-ok"
)

# The sample turns checkRootHiding on. On an image where the app can see `su`, such as the
# API 26 google_apis one (/system/xbin/su), the check must report it and the result is not
# valid, while the signature and the DEX still match: TAKYA_SMOKE_EXPECT_ROOT=1 asserts that.
# Whether `su` is there cannot be asked from the shell: the API 34 image has it too, and
# SELinux hides it from apps.
tampered=${TAKYA_SMOKE_TAMPERED:-0}
if [ "$tampered" = 1 ]; then
    markers=(
        "integrity=aborted"
        "valid=false, signatureMatches=false"
        "probe=aborted"
        "probe-expected=aborted"
    )
    native_markers=()
    report=
elif [ "${TAKYA_SMOKE_EXPECT_ROOT:-0}" = 1 ]; then
    markers+=(
        "valid=false, signatureMatches=true, dexMatches=true"
        "rootHidingDetected=true"
    )
else
    markers+=("valid=true, signatureMatches=true, dexMatches=true")
fi

status=0
# `unzip -l` into a variable, not a pipe: with pipefail, grep -q closing the pipe early fails it.
entries=$(unzip -l "$apk")
if [ "$tampered" = 1 ]; then
    native=0
elif grep -q 'lib/[^/]*/libtakya_runtime_jni\.so' <<<"$entries"; then
    native=1
elif [ "${TAKYA_SMOKE_REQUIRE_NATIVE:-0}" = 1 ]; then
    echo "  FAIL  the APK does not package libtakya_runtime_jni.so"
    exit 1
else
    native=0
    echo "  skip  virtualization and class encryption: the APK has no libtakya_runtime_jni.so"
fi

# The count a pass wrote to the protect report, or 0 when the report does not have it.
report_count() {
    local value
    value=$(grep -o "\"$1\": *[0-9]*" "$report" | grep -o '[0-9]*$' | head -n 1 || true)
    echo "${value:-0}"
}
if [ "$native" = 1 ] && [ -z "$report" ] && [ "${TAKYA_SMOKE_REQUIRE_NATIVE:-0}" = 1 ]; then
    echo "  FAIL  pass the protect report as the second argument"
    exit 1
fi
counters=()
# The probes are plain DEX: they are injected with or without the native library.
[ -n "$report" ] && counters+=(integrity_probes_injected integrity_probes_pinned)
[ "$native" = 1 ] && [ -n "$report" ] && counters+=(methods_virtualized classes_encrypted)
if [ "${#counters[@]}" -gt 0 ]; then
    for counter in "${counters[@]}"; do
        count=$(report_count "$counter")
        if [ "$count" -gt 0 ]; then
            echo "  ok    report $counter=$count"
        else
            echo "  FAIL  report $counter=$count: the pass protected nothing"
            status=1
        fi
    done
fi

# `takya protect` writes the APK again, so whoever signs it must page-align its stored `.so`
# files: the sample does not extract them, and a device refuses such an APK when they are not
# page-aligned. 16 KB is what Google Play asks for and 4 KB devices accept. An install cannot
# tell 4 KB from 16 KB, so this is the only place that sees the difference.
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
zipalign=$(ls -d "$sdk"/build-tools/*/zipalign 2>/dev/null | sort -V | tail -n 1 || true)
# Into a variable, not a pipe, for the same reason as `unzip -l` above.
zipalign_usage=$([ -n "$zipalign" ] && "$zipalign" 2>&1 || true)
if [ -z "$zipalign" ]; then
    echo "  skip  16 KB alignment: no zipalign under \$ANDROID_HOME/build-tools"
elif ! grep -q -- '-P ' <<<"$zipalign_usage"; then
    echo "  skip  16 KB alignment: $zipalign has no -P (build-tools 35 or newer)"
elif "$zipalign" -c -P 16 4 "$apk" >/dev/null 2>&1; then
    echo "  ok    native libraries aligned for 16 KB pages"
else
    echo "  FAIL  native libraries not aligned for 16 KB pages:"
    { "$zipalign" -c -v -P 16 4 "$apk" 2>&1 || true; } | grep 'BAD' | sed 's/^/        /'
    status=1
fi

adb install -r -g "$apk"
adb shell am force-stop "$pkg" >/dev/null 2>&1 || true
# The line the system logs when it starts the process of the app: it has its id.
last_start() {
    { adb logcat -d -t 3000 -s ActivityManager:I '*:S' 2>/dev/null || true; } \
        | grep -F "Start proc " | grep -F ":$pkg/" | tail -n 1 || true
}
start_before=$(last_start)
adb shell am start -W -n "$activity" >/dev/null
# The log of this launch is the log of its process. It was "the log since the time the device
# gave before the launch" (`logcat -T`), and on the API 26 emulator, in its first minutes, that
# came back empty now and then for a sample that was running and had logged everything: the
# smoke failed on every marker with nothing to show. Clearing the log first is no alternative,
# `adb logcat -c` fails on that image right after boot.
# `am start -W` can return before the process exists, so its id is asked for until there is one.
# A process that died before it was asked has none: its id is then taken from the line the
# system logged for this launch, so that what it wrote before dying can still be read.
pid=
find_pid() {
    adb shell pidof "$pkg" | tr -d '\r' || true
}
started_pid() {
    local line
    line=$(last_start)
    if [ -n "$line" ] && [ "$line" != "$start_before" ]; then
        sed -n 's/.*Start proc \([0-9][0-9]*\):.*/\1/p' <<<"$line"
    fi
}
app_log() {
    if [ -n "$pid" ]; then
        adb logcat -d --pid="$pid" "$@"
    fi
}
# The activity logs everything in onCreate and in its first composition. Wait for the last line
# it writes, not for a fixed time: an emulator that has just booted can need much longer than a
# warm one, and a fixed wait then reads an empty log. A process that is gone ends the wait.
if [ "$tampered" = 1 ]; then
    last_marker="probe-expected="
else
    last_marker="recomposed-0-times"
fi
deadline=$((SECONDS + ${TAKYA_SMOKE_TIMEOUT:-90}))
while :; do
    sleep 3
    if [ -z "$pid" ]; then
        pid=$(find_pid)
    fi
    if [ -z "$pid" ]; then
        pid=$(started_pid)
    fi
    log=$(app_log -s TakyaSample:I '*:S')
    if grep -qF -- "$last_marker" <<<"$log"; then
        break
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "  note  no \"$last_marker\" line after ${TAKYA_SMOKE_TIMEOUT:-90}s"
        break
    fi
    if [ -n "$pid" ] && [ -z "$(find_pid)" ]; then
        echo "  note  the process is gone"
        # What it logged before it died.
        log=$(app_log -s TakyaSample:I '*:S')
        break
    fi
done

# A VerifyError would abort the launch before any marker is logged.
if app_log '*:E' | grep -q 'VerifyError'; then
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
if [ "$native" = 1 ]; then
    # Whole messages, so that `vm-mix=2` does not pass on `vm-mix=20`. On a failure the sample
    # logs the exception after the name: print what it said.
    messages=$(sed 's/^.*TakyaSample: //' <<<"$log" | tr -d '\r')
    for marker in "${native_markers[@]}"; do
        if grep -qxF -- "$marker" <<<"$messages"; then
            echo "  ok    $marker"
        else
            echo "  FAIL  $marker (logged: $(grep -F -- "${marker%%=*}=" <<<"$messages" | head -n 1 || true))"
            status=1
        fi
    done
fi
if [ "$status" != 0 ]; then
    # Without a device at hand the markers alone do not say why: show what happened.
    echo "--- what the sample logged (process ${pid:-not found}) ---"
    sed 's/^.*TakyaSample: //' <<<"$log" | head -n 80
    echo "--- errors of the process ---"
    app_log '*:E' | tail -n 40 || true
    # By count, not by time or process: a crash is reported by other processes too.
    echo "--- last fatal and AndroidRuntime lines of the device ---"
    adb logcat -d -t 400 AndroidRuntime:E DEBUG:I '*:F' | tail -n 60 || true
    echo "--- last warnings of the system about the app ---"
    adb logcat -d -t 2000 '*:W' | grep -E "$pkg|ANR" | tail -n 30 || true
    echo "--- device clock: $(adb shell date | tr -d '\r' || true); its last log lines ---"
    adb logcat -d -t 5 || true
    # A process that is alive and silent hangs somewhere: ask it where. Emulator images let the
    # shell become root; anywhere else this prints nothing.
    now=$(find_pid)
    if [ -n "$now" ]; then
        echo "--- main thread of process $now ---"
        adb shell "su 0 kill -3 $now" >/dev/null 2>&1 || true
        sleep 3
        { adb shell "su 0 cat /data/anr/traces.txt" 2>/dev/null || true; } \
            | tr -d '\r' | awk '/^"main"/{f=1} f&&/^$/{exit} f' | head -n 60
    fi
fi
exit $status
