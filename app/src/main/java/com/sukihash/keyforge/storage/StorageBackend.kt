package com.sukihash.keyforge.storage

import java.io.File

/**
 * Common contract for KeyForge storage backends.
 *
 * Implementations must validate names and must not silently overwrite existing files.
 */
interface StorageBackend {
    val id: String
    val displayName: String

    suspend fun listKeystores(): List<File>

    suspend fun importKeystore(source: File, destinationName: String): Result<File>

    suspend fun deleteKeystore(name: String): Result<Unit>
}
