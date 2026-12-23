# Takya fuzz targets

These libFuzzer targets live outside the main Cargo workspace so `cargo test --workspace` stays stable.

```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run dex_parse
cargo +nightly fuzz run arsc_parse
cargo +nightly fuzz run pb_parse
```

- `dex_parse` — parse / verify / round-trip DEX v035–v041 containers
- `arsc_parse` — parse / rewrite `resources.arsc`
- `pb_parse` — decode / encode AAB `resources.pb`

Seed corpora can be copied from `crates/takya-dex/tests/fixtures` and fixture APK/AAB tables.
