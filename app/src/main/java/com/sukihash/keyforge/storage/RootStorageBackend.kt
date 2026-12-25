package com.sukihash.keyforge.storage

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Root-first backend. Directory and files are restricted to root (0700/0600). */
class RootStorageBackend(
    private val shell: RootShell = RootShell(),
    private val directory: String = "/data/adb/keystore"
) : StorageBackend {
    override val id = "root"
    override val displayName = "Root · /data/adb/keystore"

    override suspend fun initialize() = withContext(Dispatchers.IO) {
        val output = shell.requireSuccess(
            "id -u; mkdir -p '$directory' && chmod 700 '$directory' && test -d '$directory'"
        ).toString(Charsets.UTF_8).trim()
        require(output.lineSequence().firstOrNull() == "0") { "Root 权限不可用" }
    }

    override suspend fun listKeystores(): List<StorageItem> = withContext(Dispatchers.IO) {
        val output = shell.requireSuccess("find '$directory' -maxdepth 1 -type f -print 2>/dev/null")
            .toString(Charsets.UTF_8)
        output.lineSequence()
            .map { it.substringAfterLast('/') }
            .filter { name -> name.isNotBlank() && name.substringAfterLast('.', "").lowercase() in
                setOf("jks", "p12", "pfx", "pkcs12") }
            .distinct()
            .sortedBy { it.lowercase() }
            .map { StorageItem(it) }
            .toList()
    }

    override suspend fun readKeystore(name: String): ByteArray = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        shell.requireSuccess("test -f '$directory/$name' && cat '$directory/$name'")
    }

    override suspend fun saveKeystore(name: String, data: ByteArray): Unit = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        val temporary = "$directory/.$name.${java.util.UUID.randomUUID()}.tmp"
        val destination = "$directory/$name"
        val script = "umask 077; mkdir -p '$directory' && chmod 700 '$directory' && " +
            "cat > '$temporary' && chmod 600 '$temporary' && ln '$temporary' '$destination'; " +
            "result=\$?; rm -f '$temporary'; exit \$result"
        shell.requireSuccess(script, data)
        Unit
    }

    override suspend fun deleteKeystore(name: String): Unit = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        shell.requireSuccess("test -f '$directory/$name' && rm '$directory/$name'")
        Unit
    }
}
