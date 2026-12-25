# KeyForge

KeyForge is an Android key-store manager focused on creating, validating, importing, exporting, and backing up JKS and PKCS12 keystores.

## Project status

Early development. The first milestone establishes the Android application, storage abstraction, and private app storage backend. Shizuku, Root, SAF, and encrypted backup integrations will be added incrementally.

## Planned storage backends

- **App-private storage** — default; available without additional permissions.
- **SAF** — user-selected document or directory access.
- **Shizuku** — operations limited to the identity and paths actually available to the Shizuku service (commonly ADB Shell, UID 2000).
- **Root** — optional privileged backend, including a configurable protected location such as `/data/adb/keystore/`.
- **Encrypted backup** — portable backup independent of the primary storage backend.

`/data/local/tmp/` is treated as a temporary exchange location, not a durable keystore location.

## Security principles

- Never commit keystore files, private keys, passwords, signing credentials, or backups.
- Never log passwords or secret key material.
- Prefer Android Keystore to protect locally generated backup-encryption keys.
- Portable backups must also support a separately supplied recovery passphrase; they must not depend solely on a device-bound Android Keystore key.
- Validate a backup before restoring it, and never overwrite an existing keystore silently.
- Treat storage availability as a runtime capability, not an assumption based only on whether Shizuku or Root is connected.

## Development

- Kotlin
- Jetpack Compose
- Android Gradle Plugin 8.9.2
- Gradle 8.11.1
- JDK 17

The project currently contains a minimal application shell and the first private-storage abstraction.