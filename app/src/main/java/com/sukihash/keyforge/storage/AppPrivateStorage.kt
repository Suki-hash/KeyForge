package com.sukihash.keyforge.storage

import android.content.Context
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Default storage backend. Files stay inside this app's sandbox and are not
 * directly accessible to Termux or other ordinary apps.
 */
class AppPrivateStorage(context: Context) : StorageBackend {
    private val directory = File(context.filesDir, "keystores")

    override val id: String = "app_private"
    override val displayName: String = "应用私有存储"

    init {
        check(directory.exists() || directory.mkdirs()) {
            "Unable to create private keystore directory"
        }
    }

    override suspend fun listKeystores(): List<File> = withContext(Dispatchers.IO) {
        directory.listFiles()
            ?.filter { it.isFile && it.extension.lowercase() in setOf("jks", "p12", "pfx", "pkcs12") }
            ?.sortedBy { it.name.lowercase() }
            .orEmpty()
    }

    override suspend fun importKeystore(source: File, destinationName: String): Result<File> =
        withContext(Dispatchers.IO) {
            runCatching {
                require(source.isFile) { "Source file does not exist" }
                require(isSafeFileName(destinationName)) { "Invalid destination name" }
                require(destinationName.substringAfterLast('.', "").lowercase() in
                    setOf("jks", "p12", "pfx", "pkcs12")) { "Unsupported keystore extension" }

                val destination = File(directory, destinationName)
                require(!destination.exists()) { "Destination already exists" }
                source.inputStream().use { input ->
                    destination.outputStream().use { output -> input.copyTo(output) }
                }
                destination
            }
        }

    override suspend fun deleteKeystore(name: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                require(isSafeFileName(name)) { "Invalid keystore name" }
                val target = File(directory, name).canonicalFile
                require(target.parentFile == directory.canonicalFile) { "Invalid path" }
                require(target.isFile && target.delete()) { "Unable to delete keystore" }
            }
        }

    private fun isSafeFileName(name: String): Boolean =
        name.isNotBlank() &&
            name != "." &&
            name != ".." &&
            '/' !in name &&
            '\\' !in name
}
