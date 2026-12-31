# Releasing Takya

Artifacts are built by [`.github/workflows/release.yml`](.github/workflows/release.yml), triggered by
pushing a tag such as `v1.0.0-rc.1` or `v1.0.0` (or run by hand with the `version` input). The workflow builds,
checksums and gathers everything into a **draft** GitHub release:

- `takya` CLI for `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`,
  `windows-aarch64` (each a `.tar.gz` / `.zip` with its `.sha256`);
- `takya-runtime-android-<version>.aar` and the three `libtakya_runtime_jni-*.so`;
- the Gradle plugin as a Maven-layout zip;
- `SHA256SUMS.txt` over every asset.

Review the draft, then publish it.

The tag sets the version of the AAR and the Gradle plugin. The CLI reports the workspace version in
`Cargo.toml`, so bump it in the same pull request that dates the CHANGELOG entry. The AAR and the plugin
are pushed to GitHub Packages by the workflow itself, before the draft is reviewed, and a published
version cannot be replaced: tag a release candidate (`v1.0.0-rc.1`) first when the workflow changed.

The plugin's default `cliVersion` and `runtimeVersion` (`TakyaExtension.kt`) must name a CLI whose
checksums are already in `takya-cli-checksums.properties`. A release cannot carry its own checksums, so
those defaults trail by one: record the checksums after publishing and raise the defaults in the next
release.

## Publishing to the public registries (manual, not reversible)

These steps need credentials and cannot be taken back, so they are deliberately left out of the
workflow. Run them from a reviewed tag once the GitHub release looks right.

- **crates.io** — the Rust crates, in dependency order:
  `takya-dex`, `takya-mapping`, `takya-passes`, `takya-res`, `takya-integrity`, `takya-attestation`, `takya-cli`.
  `cargo publish -p <crate>` for each, with `CARGO_REGISTRY_TOKEN` set.
- **Maven Central** — `takya-runtime-android`. Stage `runtime/takya-runtime-android/build/dist-repository`
  to a Sonatype OSSRH staging repo, verify, then release. The artifacts are already signed-checksummed;
  Central also requires GPG signatures and `sources`/`javadoc` jars.
- **Gradle Plugin Portal** — `io.nubit.takya`. `./gradlew publishPlugins` from `gradle-plugin/` with the
  portal key/secret.

After publishing the CLI, record checksums in
`gradle-plugin/src/main/resources/takya-cli-checksums.properties`:

- archive: `<version>.<classifier>.archive=<hex>` from `SHA256SUMS.txt` (the `.tar.gz` / `.zip`);
- extracted binary: `<version>.<classifier>=<hex>` of `takya` / `takya.exe`.

The plugin downloads `takya-<tag>-<classifier>.tar.gz` (or `.zip`) from GitHub Releases, verifies the
archive SHA-256 **before** extracting, then caches the binary. Runtime consumers depend on
`io.nubit.takya:takya-runtime-android:<version without v>`; the GitHub asset is
`takya-runtime-android-<tag>.aar`.
