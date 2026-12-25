# KeyForge

KeyForge is a personal Android keystore manager for creating, inspecting, importing, exporting, and backing up JKS and PKCS12 keystores.

## Current status

The project is in active development. Current functionality includes:

- RSA key-pair and self-signed X.509 certificate generation.
- PKCS12 generation through Bouncy Castle.
- Native JKS generation when the Android runtime provides a JKS provider.
- Termux `keytool` fallback for JKS generation when the Android runtime has no JKS provider.
- Verification after generation: native providers reopen and inspect the keystore; the Termux path validates the JKS with `keytool -list` before transferring it.
- Root-first storage in `/data/adb/keystore/`, with app-private fallback.

## Storage and tool backends

- **Root** — preferred on the owner's device; the default protected directory is `/data/adb/keystore/`.
- **App-private storage** — automatic fallback when Root is unavailable.
- **SAF** — planned user-selected document and directory access.
- **Shizuku** — planned ADB Shell / Shizuku backend. Its permissions will be detected independently of Root.
- **Termux** — optional `RUN_COMMAND` integration. It currently provides a keytool capability check and a constrained JKS generation fallback. It does not grant KeyForge direct access to Termux's private app directory.
- **Encrypted backup** — planned portable backup independent of the primary storage backend.

For Termux JKS generation, KeyForge sends a fixed script and non-secret parameters to Termux, passes passwords through the command's stdin rather than command-line arguments, creates a temporary file in Termux's private temporary directory, validates it with keytool, and returns the small keystore payload to KeyForge. The temporary file is removed by a shell cleanup trap.

`/data/local/tmp/` is treated as a temporary exchange location, not durable keystore storage.

## Termux integration setup

See [docs/TERMUX_SETUP.md](docs/TERMUX_SETUP.md).

KeyForge requests Termux's `com.termux.permission.RUN_COMMAND` permission. Termux must also have `allow-external-apps=true` configured. Enabling this setting is a trust decision: do not grant this permission to apps you do not trust. KeyForge only invokes fixed, app-authored commands; it does not expose arbitrary shell command entry.

## Security principles

- Never commit keystore files, private keys, passwords, signing credentials, or backups.
- Never log passwords or secret key material.
- Keep privileged storage paths fixed or strictly validated; never interpolate untrusted file names into shell commands.
- Passwords for the Termux keytool operation are sent through stdin, not command-line arguments.
- Use Android Keystore to protect locally generated backup-encryption keys.
- Portable backups must also support a separately supplied recovery passphrase; they must not depend solely on a device-bound Android Keystore key.
- Validate a backup before restoring it, and never overwrite an existing keystore silently.
- Treat Root, Shizuku, and Termux as separate runtime capabilities.

## Development

- Kotlin
- Jetpack Compose
- Android Gradle Plugin 8.9.2
- Gradle 8.11.1
- JDK 17
