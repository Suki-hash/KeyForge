package com.sukihash.keyforge.storage

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class StorageItem(val name: String, val sizeBytes: Long? = null)

/** Byte-oriented contract shared by local, SAF and privileged storage. */
interface StorageBackend {
    val id: String
    val displayName: String
    suspend fun initialize()
    suspend fun listKeystores(): List<StorageItem>
    suspend fun readKeystore(name: String): ByteArray
    suspend fun saveKeystore(name: String, data: ByteArray)
    suspend fun deleteKeystore(name: String)
}

class StorageBackendSelector(private val context: Context) {
    suspend fun select(): StorageBackend = withContext(Dispatchers.IO) {
        val root = RootStorageBackend()
        if (runCatching { root.initialize() }.isSuccess) root
        else AppPrivateStorage(context).also { it.initialize() }
    }
}

internal fun validateKeystoreName(name: String) {
    require(name.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,119}"))) {
        "文件名只能包含字母、数字、点、下划线和连字符"
    }
    require(name.substringAfterLast('.', "").lowercase() in setOf("jks", "p12", "pfx", "pkcs12")) {
        "不支持的密钥库扩展名"
    }
}
