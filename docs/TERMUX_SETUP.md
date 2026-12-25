# Termux integration setup

KeyForge can optionally ask Termux to run its own `keytool` executable. This is done through Termux's documented `RUN_COMMAND` service, not by reading Termux's private application directory.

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

## Security note

The `allow-external-apps` setting allows permitted third-party apps to request command execution in Termux's context. Only enable it for apps you trust. KeyForge currently uses a fixed command path and fixed `-help` argument for a capability check. It does not provide a free-form shell command field.

This probe does not access Termux's private files or create a keystore. A later milestone can add a carefully constrained keytool workflow and an explicit SAF/shared-folder handoff.

Official documentation: https://github.com/termux/termux-app/wiki/RUN_COMMAND-Intent
