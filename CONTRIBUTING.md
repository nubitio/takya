# Contribuir a Takya

Gracias por contribuir a **Takya** (`io.nubit.takya`). Este repositorio es Apache-2.0.

## Requisitos

- Rust estable (ver `rust-toolchain.toml`)
- `rustfmt` y `clippy`
- JDK 21 para `gradle-plugin/` y el sample Android
- Opcional para validación Android: `javac`, `d8`, `dexdump`, Android SDK

## Flujo de trabajo

1. Crea una rama descriptiva a partir de `main`.
2. Mantén los cambios incrementales y cubiertos por tests reales.
3. Antes de abrir un PR, ejecuta:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p takya-cli
bash scripts/publish-dry-run.sh
cd gradle-plugin && ./gradlew test functionalTest publishToMavenLocal -PtakyaCliBinary=../target/debug/takya
```

4. No publiques crates en crates.io desde un PR de contribución salvo acuerdo explícito de los maintainers.
5. No hagas merge de tu propio PR; la revisión corresponde a los maintainers.

## Estilo

- `takya-dex` no debe usar `unsafe` (`#![forbid(unsafe_code)]`).
- El parser debe devolver errores en entradas malformadas; no debe entrar en pánico.
- Los ADRs viven en `docs/adr/`. Un cambio de arquitectura requiere actualizar el ADR correspondiente.

## Reportar problemas

Incluye versión de Rust, comando ejecutado, fixture DEX/APK si aplica, y el mensaje de error completo.
