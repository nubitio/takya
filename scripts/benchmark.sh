#!/usr/bin/env bash
# Reproducible Takya protect benchmark over fixture APK/AAB inputs.
# Writes JSON metrics and a Markdown summary. In GitHub Actions, also appends
# the Markdown to $GITHUB_STEP_SUMMARY.
set -euo pipefail

cd "$(dirname "$0")/.."
out=${1:-target/takya-bench}
cargo build -p takya-cli
./target/debug/takya benchmark --output-dir "$out"
echo "metrics: $out/apk-takya-metrics.json $out/aab-takya-metrics.json"
echo "summary: $out/takya-benchmark.md"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$out/takya-benchmark.md" >> "$GITHUB_STEP_SUMMARY"
fi
