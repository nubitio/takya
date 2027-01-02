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

These steps need credentials and cannot be taken back. They are **not** part of `release.yml`.
[`.github/workflows/publish.yml`](.github/workflows/publish.yml) is `workflow_dispatch` only: it never
runs on push, pull request or tag. Each registry stays off unless its boolean input is true **and**
`confirm` equals `version`.

Do not run that workflow until the GitHub release looks right **and** the accounts below exist.

### Owner setup (once)

1. **crates.io** — create a token and store it as the GitHub Actions secret `CARGO_REGISTRY_TOKEN`.
   Confirm the crate names `takya-dex`, `takya-mapping`, `takya-passes`, `takya-res`,
   `takya-integrity`, `takya-attestation` and `takya-cli` are available (or already owned).
2. **Maven Central / Sonatype Central Portal** — register the namespace `io.nubit` (DNS or GitHub
   verification). Create a Portal user token (`CENTRAL_USERNAME`, `CENTRAL_TOKEN`). Create a GPG key,
   publish the public key to a public keyserver, and store the ASCII-armored private key as
   `MAVEN_GPG_PRIVATE_KEY`, the key id as `MAVEN_GPG_KEY_ID`, and the passphrase as
   `MAVEN_GPG_PASSPHRASE`.
3. **Gradle Plugin Portal** — register an account, claim the plugin id `io.nubit.takya` on first
   publication, and store `GRADLE_PUBLISH_KEY` and `GRADLE_PUBLISH_SECRET`.

Until those namespaces and secrets exist, consumers keep using GitHub Releases and GitHub Packages.

### What each registry publishes

- **crates.io** — in dependency order:
  `takya-dex`, `takya-mapping`, `takya-res`, `takya-attestation`, `takya-vm`, `takya-passes`,
  `takya-integrity`, `takya-cli`. The list lives in `publish.yml`, and
  `scripts/publish-dry-run.sh` fails when a publishable crate is missing from it or comes before
  one of its Takya dependencies: a publication cannot be taken back, so a list that stops halfway
  leaves the first crates on crates.io without the rest. `takya-runtime-jni` and `takya-ios-core`
  have `publish = false` (they ship inside the AAR and the XCFramework), as do the two example
  servers and `takya-app-attest`, which stays off crates.io while iOS is a preview (ADR-019); a
  backend can depend on it from git. `fuzz/` is not a workspace member for publication.
- **Maven Central** — `io.nubit.takya:takya-runtime-android`. The AAR build signs publications when
  the in-memory GPG properties are set, attaches sources and an empty javadoc jar, and
  `./gradlew :centralPortalBundle` zips `build/dist-repository`. The workflow uploads that bundle to
  the Central Portal with `publishingType=USER_MANAGED`, so a human still clicks Publish after
  validation.
- **Gradle Plugin Portal** — `io.nubit.takya`. `./gradlew publishPlugins` from `gradle-plugin/` with
  `GRADLE_PUBLISH_KEY` / `GRADLE_PUBLISH_SECRET`. Metadata (`website`, `vcsUrl`, tags) lives in
  `gradle-plugin/build.gradle.kts`.

Local checks that do **not** publish:

```bash
bash scripts/publish-dry-run.sh
cd gradle-plugin && ./gradlew publishToMavenLocal
# publishPlugins --validate-only talks to the Plugin Portal and needs API keys;
# do not run it from CI.
# AAR (needs Android SDK):
cd runtime/takya-runtime-android && ./gradlew publishToMavenLocal
```

`cargo publish --dry-run` works for crates whose Takya dependencies are already on crates.io. Until
the first crates.io release, dependent crates are checked with `cargo package --locked --list`.

After publishing the CLI, record checksums in
`gradle-plugin/src/main/resources/takya-cli-checksums.properties`:

- archive: `<version>.<classifier>.archive=<hex>` from `SHA256SUMS.txt` (the `.tar.gz` / `.zip`);
- extracted binary: `<version>.<classifier>=<hex>` of `takya` / `takya.exe`.

The plugin downloads `takya-<tag>-<classifier>.tar.gz` (or `.zip`) from GitHub Releases, verifies the
archive SHA-256 **before** extracting, then caches the binary. Runtime consumers depend on
`io.nubit.takya:takya-runtime-android:<version without v>`; the GitHub asset is
`takya-runtime-android-<tag>.aar`.
