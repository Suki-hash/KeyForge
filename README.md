# KeyForge

KeyForge is a personal Android keystore manager for creating, inspecting, importing, exporting, and backing up JKS and PKCS12 keystores.

## Current status

The project is in active development. The current milestone includes:

- RSA key-pair and self-signed X.509 certificate generation.
- PKCS12 support through Bouncy Castle; JKS is enabled when a compatible provider is available.
- Post-write verification by reopening the keystore and validating the certificate signature.
- Root-first storage in `/data/adb/keystore/`, with app-private fallback.
- A narrow optional Termux bridge that checks whether Termux's `keytool` is available.

The Termux bridge currently performs a capability probe only. It does not yet use Termux as the keystore-generation engine or access Termux's private files.

## Storage backends

- **Root** — preferred on the owner's device; the default protected directory is `/data/adb/keystore/`.
- **App-private storage** — automatic fallback when Root is unavailable.
- **SAF** — planned user-selected document and directory access.
- **Shizuku** — planned ADB Shell / Shizuku backend. Its permissions will be detected independently of Root.
- **Termux** — optional command-line tool provider through the official `RUN_COMMAND` intent. It does not grant KeyForge direct access to Termux's private app directory.
- **Encrypted backup** — planned portable backup independent of the primary storage backend.

`/data/local/tmp/` is treated as a temporary exchange location, not durable keystore storage.

## Termux integration setup

See [docs/TERMUX_SETUP.md](docs/TERMUX_SETUP.md).

KeyForge requests Termux's `com.termux.permission.RUN_COMMAND` permission. Termux must also have `allow-external-apps=true` configured. Enabling this setting is a trust decision: do not grant this permission to apps you do not trust. KeyForge currently invokes only the fixed `keytool -help` capability check and does not expose arbitrary shell commands.

## Security principles

- Never commit keystore files, private keys, passwords, signing credentials, or backups.
- Never log passwords or secret key material.
- Keep privileged storage paths fixed or strictly validated; never interpolate untrusted file names into shell commands.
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
