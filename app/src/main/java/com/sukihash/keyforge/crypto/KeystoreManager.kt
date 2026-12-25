package com.sukihash.keyforge.crypto

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import java.util.Locale
import java.util.UUID
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

class KeystoreManager {
    companion object {
        private const val BC_PROVIDER = "BC"
        init {
            if (Security.getProvider(BC_PROVIDER) == null) Security.addProvider(BouncyCastleProvider())
        }
    }

    fun generateBytes(
        temporaryDirectory: File,
        request: GenerateKeystoreRequest
    ): Result<Pair<ByteArray, KeystoreInspection>> = runCatching {
        check(temporaryDirectory.exists() || temporaryDirectory.mkdirs()) { "无法创建临时目录" }
        val temporary = File(temporaryDirectory, "keyforge-${UUID.randomUUID()}.${request.format.fileExtension}")
        try {
            val inspection = generate(temporary, request).getOrThrow()
            temporary.readBytes() to inspection
        } finally {
            if (temporary.exists()) temporary.delete()
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
        }
    }

    fun generate(destination: File, request: GenerateKeystoreRequest): Result<KeystoreInspection> =
        runCatching {
            validateRequest(destination, request)
            val provider = providerFor(request.format)
            val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
            keyPairGenerator.initialize(request.keySize)
            val keyPair = keyPairGenerator.generateKeyPair()

            val now = System.currentTimeMillis()
            val notBefore = Date(now - 60_000)
            val notAfter = Date(now + request.validityDays * 86_400_000L)
            val subject = X500Name("CN=${escapeDn(request.commonName)},O=${escapeDn(request.organization)}")
            val serial = BigInteger(160, java.security.SecureRandom()).abs().max(BigInteger.ONE)
            val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider(BC_PROVIDER).build(keyPair.private)
            val certificate = JcaX509CertificateConverter().setProvider(BC_PROVIDER).getCertificate(
                JcaX509v3CertificateBuilder(subject, serial, notBefore, notAfter, subject, keyPair.public).build(signer)
            )

            certificate.checkValidity(Date())
            certificate.verify(keyPair.public)

            val keyStore = KeyStore.getInstance(request.format.name, provider)
            keyStore.load(null, request.keystorePassword)
            keyStore.setKeyEntry(request.alias, keyPair.private, request.keyPassword, arrayOf(certificate))

            destination.parentFile?.let { parent ->
                check(parent.exists() || parent.mkdirs()) { "无法创建目标目录" }
            }
            check(!destination.exists()) { "目标文件已存在" }

            val temporary = File(
                destination.parentFile ?: destination.absoluteFile.parentFile,
                ".${destination.name}.${UUID.randomUUID()}.tmp"
            )
            try {
                FileOutputStream(temporary).use { output ->
                    keyStore.store(output, request.keystorePassword)
                    output.fd.sync()
                }
                check(temporary.renameTo(destination)) { "无法完成密钥库文件写入" }
                destination.setReadable(false, false)
                destination.setWritable(false, false)
                destination.setReadable(true, true)
                destination.setWritable(true, true)
            } finally {
                if (temporary.exists()) temporary.delete()
            }

            val reopened = KeyStore.getInstance(request.format.name, provider)
            FileInputStream(destination).use { input -> reopened.load(input, request.keystorePassword) }
            val restoredPrivateKey = reopened.getKey(request.alias, request.keyPassword)
            check(restoredPrivateKey is PrivateKey) { "生成的私钥无法重新读取" }
            val restoredCertificate = reopened.getCertificate(request.alias) as? X509Certificate
                ?: error("生成的证书无法重新读取")
            restoredCertificate.verify(keyPair.public)

            inspect(destination, request.keystorePassword, request.format).getOrThrow()
        }.also {
            request.keystorePassword.fill(0.toChar())
            request.keyPassword.fill(0.toChar())
        }

    fun inspect(
        file: File,
        password: CharArray,
        format: KeystoreFormat? = KeystoreFormat.fromFileName(file.name)
    ): Result<KeystoreInspection> = runCatching {
        require(file.isFile && file.canRead()) { "密钥库文件不可读" }
        val resolvedFormat = requireNotNull(format) { "不支持的密钥库扩展名" }
        val provider = providerFor(resolvedFormat)
        val keyStore = KeyStore.getInstance(resolvedFormat.name, provider)
        FileInputStream(file).use { input -> keyStore.load(input, password) }

        val entries = keyStore.aliases().toList().map { alias ->
            val certificate = keyStore.getCertificate(alias) as? X509Certificate
            KeystoreEntryInfo(
                alias = alias,
                isKeyEntry = keyStore.isKeyEntry(alias),
                subject = certificate?.subjectX500Principal?.name,
                issuer = certificate?.issuerX500Principal?.name,
                serialNumber = certificate?.serialNumber?.toString(16),
                notBeforeMillis = certificate?.notBefore?.time,
                notAfterMillis = certificate?.notAfter?.time,
                sha256Fingerprint = certificate?.let(::fingerprint)
            )
        }
        KeystoreInspection(resolvedFormat, entries)
    }

    fun supportsFormat(format: KeystoreFormat): Boolean =
        runCatching { providerFor(format) }.isSuccess

    private fun providerFor(format: KeystoreFormat): java.security.Provider? =
        when (format) {
            KeystoreFormat.PKCS12 -> Security.getProvider(BC_PROVIDER) ?: error("Bouncy Castle provider 不可用")
            KeystoreFormat.JKS -> Security.getProviders().firstOrNull { provider ->
                runCatching { KeyStore.getInstance("JKS", provider) }.isSuccess
            } ?: error("当前 Android 运行时不提供 JKS 支持")
        }

    private fun validateRequest(destination: File, request: GenerateKeystoreRequest) {
        require(request.alias.isNotBlank() && request.alias.length <= 128) { "别名长度必须为 1–128 个字符" }
        require(request.alias.none { it.isISOControl() }) { "别名包含控制字符" }
        require(request.keystorePassword.size >= 6) { "密钥库密码至少需要 6 个字符" }
        require(request.keyPassword.size >= 6) { "私钥密码至少需要 6 个字符" }
        require(request.keySize in setOf(2048, 3072, 4096)) { "RSA 位数必须为 2048、3072 或 4096" }
        require(request.validityDays in 1..36_500) { "证书有效期必须在 1 到 36500 天之间" }
        require(request.commonName.isNotBlank() && request.organization.isNotBlank()) { "证书主体信息不能为空" }
        require(!destination.exists()) { "目标文件已存在" }
        require(destination.name.endsWith(".${request.format.fileExtension}", ignoreCase = true)) {
            "文件扩展名与所选格式不匹配"
        }
    }

    private fun fingerprint(certificate: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            .joinToString(":") { "%02X".format(Locale.ROOT, it) }

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun <T> java.util.Enumeration<T>.toList(): List<T> =
        buildList { while (hasMoreElements()) add(nextElement()) }
}
