package com.sukihash.keyforge.storage

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class AppPrivateStorage(context: Context) : StorageBackend {
    private val directory = File(context.filesDir, "keystores")
    override val id = "app_private"
    override val displayName = "应用私有存储"

    override suspend fun initialize() = withContext(Dispatchers.IO) {
        check(directory.exists() || directory.mkdirs()) { "无法创建应用私有目录" }
        check(directory.isDirectory) { "密钥库路径不是目录" }
    }

    override suspend fun listKeystores(): List<StorageItem> = withContext(Dispatchers.IO) {
        directory.listFiles()
            ?.filter { it.isFile && it.extension.lowercase() in setOf("jks", "p12", "pfx", "pkcs12") }
            ?.sortedBy { it.name.lowercase() }
            ?.map { StorageItem(it.name, it.length()) }
            .orEmpty()
    }

    override suspend fun readKeystore(name: String): ByteArray = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        val target = File(directory, name).canonicalFile
        require(target.parentFile == directory.canonicalFile && target.isFile) { "密钥库不存在" }
        target.readBytes()
    }

    override suspend fun saveKeystore(name: String, data: ByteArray): Unit = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        val destination = File(directory, name)
        require(!destination.exists()) { "目标文件已存在，不会覆盖" }
        val temporary = File(directory, ".$name.${UUID.randomUUID()}.tmp")
        try {
            FileOutputStream(temporary).use { output ->
                output.write(data)
                output.fd.sync()
            }
            check(temporary.renameTo(destination)) { "无法完成密钥库保存" }
            destination.setReadable(false, false)
            destination.setWritable(false, false)
            destination.setReadable(true, true)
            destination.setWritable(true, true)
        } finally {
            if (temporary.exists()) temporary.delete()
        }
        Unit
    }

    override suspend fun deleteKeystore(name: String) = withContext(Dispatchers.IO) {
        validateKeystoreName(name)
        val target = File(directory, name).canonicalFile
        require(target.parentFile == directory.canonicalFile && target.isFile) { "密钥库不存在" }
        check(target.delete()) { "无法删除密钥库" }
    }
}
