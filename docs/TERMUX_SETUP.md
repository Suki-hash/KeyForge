# Termux integration setup

KeyForge can optionally use Termux's own `keytool` executable. It communicates through Termux's documented `RUN_COMMAND` service; it does not read Termux's private application directory directly.

## Requirements

1. Install Termux and a Java package that provides `keytool` (for example, an OpenJDK package).
2. In Termux, configure `~/.termux/termux.properties` with:

   ```properties
   allow-external-apps = true
   ```

3. Restart Termux after changing the property.
4. Install KeyForge, then open Android Settings → Apps → KeyForge → Permissions and grant **Run commands in Termux environment** (the wording may vary).
5. Return to KeyForge and tap **检测 Termux keytool**.

The integration requires a Termux version that supports returning command results through `RUN_COMMAND` (Termux 0.109 or later).

## What KeyForge uses Termux for

- A capability probe using the fixed `keytool -help` command.
- JKS generation only when the Android runtime does not provide a JKS KeyStore provider.

For JKS generation, KeyForge runs a fixed Bash script with validated positional parameters. Passwords are passed through stdin, not command-line arguments. The script creates a temporary JKS inside Termux's private temporary directory, validates it with `keytool -list`, emits the file as Base64, and removes the temporary file on exit. KeyForge then stores the returned bytes through its selected storage backend.

The app does not provide a free-form shell command field and does not read Termux's private home directory.

## Security note

The `allow-external-apps` setting allows permitted third-party apps to request command execution in Termux's context. Only enable it for apps you trust. Review the permissions granted to KeyForge. If Termux is not configured or the command permission is unavailable, the Termux fallback will fail clearly rather than silently using another privilege path.

Official documentation: https://github.com/termux/termux-app/wiki/RUN_COMMAND-Intent
