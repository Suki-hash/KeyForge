package com.sukihash.keyforge.crypto

import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import java.util.Locale
import java.util.UUID
import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Creates and inspects portable software keystores.
 *
 * PKCS12 uses the bundled Bouncy Castle provider. JKS is enabled only when the
 * Android runtime exposes a JKS provider; unsupported formats fail explicitly.
 */
class KeystoreManager {
    companion object {
        private const val BC_PROVIDER = "BC"

        init {
            if (Security.getProvider(BC_PROVIDER) == null) {
                Security.addProvider(BouncyCastleProvider())
            }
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
            val subject = X500Name(
                "CN=${escapeDn(request.commonName)},O=${escapeDn(request.organization)}"
            )
            val serial = BigInteger(160, java.security.SecureRandom()).abs().max(BigInteger.ONE)
            val signer = JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BC_PROVIDER)
                .build(keyPair.private)
            val certificate = JcaX509CertificateConverter()
                .setProvider(BC_PROVIDER)
                .getCertificate(
                    JcaX509v3CertificateBuilder(
                        subject,
                        serial,
                        notBefore,
                        notAfter,
                        subject,
                        keyPair.public
                    ).build(signer)
                )

            certificate.checkValidity(Date())
            certificate.verify(keyPair.public)

            val keyStore = KeyStore.getInstance(request.format.name, provider)
            keyStore.load(null, request.keystorePassword)
            keyStore.setKeyEntry(
                request.alias,
                keyPair.private,
                request.keyPassword,
                arrayOf(certificate)
            )

            destination.parentFile?.let { parent ->
                check(parent.exists() || parent.mkdirs()) { "Unable to create destination directory" }
            }
            check(!destination.exists()) { "Destination already exists" }

            val temporary = File(destination.parentFile ?: destination.absoluteFile.parentFile,
                ".${destination.name}.${UUID.randomUUID()}.tmp")
            try {
                FileOutputStream(temporary).use { output ->
                    keyStore.store(output, request.keystorePassword)
                    output.fd.sync()
                }
                check(temporary.renameTo(destination)) { "Unable to finalize keystore file" }
                destination.setReadable(false, false)
                destination.setWritable(false, false)
                destination.setReadable(true, true)
                destination.setWritable(true, true)
            } finally {
                if (temporary.exists()) temporary.delete()
            }

            val reopened = KeyStore.getInstance(request.format.name, provider)
            FileInputStream(destination).use { input ->
                reopened.load(input, request.keystorePassword)
            }
            val restoredPrivateKey = reopened.getKey(request.alias, request.keyPassword)
            check(restoredPrivateKey is PrivateKey) { "Generated private key could not be read back" }
            val restoredCertificate = reopened.getCertificate(request.alias) as? X509Certificate
                ?: error("Generated certificate could not be read back")
            restoredCertificate.verify(keyPair.public)

            inspect(destination, request.keystorePassword, request.format).getOrThrow()
        }.also {
            request.keystorePassword.fill('\u0000')
            request.keyPassword.fill('\u0000')
        }

    fun inspect(
        file: File,
        password: CharArray,
        format: KeystoreFormat? = KeystoreFormat.fromFileName(file.name)
    ): Result<KeystoreInspection> = runCatching {
        require(file.isFile && file.canRead()) { "Keystore file is not readable" }
        val resolvedFormat = requireNotNull(format) { "Unsupported keystore extension" }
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

    private fun providerFor(format: KeystoreFormat): java.security.Provider? {
        return when (format) {
            KeystoreFormat.PKCS12 -> Security.getProvider(BC_PROVIDER)
                ?: error("Bouncy Castle provider is unavailable")
            KeystoreFormat.JKS -> {
                val provider = Security.getProviders().firstOrNull { provider ->
                    runCatching { KeyStore.getInstance("JKS", provider) }.isSuccess
                }
                provider ?: error("This Android runtime does not provide JKS support")
            }
        }
    }

    private fun validateRequest(destination: File, request: GenerateKeystoreRequest) {
        require(request.alias.isNotBlank() && request.alias.length <= 128) { "Alias must be 1–128 characters" }
        require(request.alias.none { it.isISOControl() }) { "Alias contains control characters" }
        require(request.keystorePassword.size >= 6) { "Keystore password must contain at least 6 characters" }
        require(request.keyPassword.size >= 6) { "Key password must contain at least 6 characters" }
        require(request.keySize in setOf(2048, 3072, 4096)) { "RSA key size must be 2048, 3072, or 4096" }
        require(request.validityDays in 1..36_500) { "Validity must be between 1 and 36500 days" }
        require(request.commonName.isNotBlank() && request.organization.isNotBlank()) { "Certificate subject fields cannot be blank" }
        require(!destination.exists()) { "Destination already exists" }
        require(destination.name.endsWith(".${request.format.fileExtension}", ignoreCase = true)) {
            "File extension does not match selected format"
        }
    }

    private fun fingerprint(certificate: X509Certificate): String =
        MessageDigest.getInstance("SHA-256")
            .digest(certificate.encoded)
            .joinToString(":") { "%02X".format(Locale.ROOT, it) }

    private fun escapeDn(value: String): String =
        value.replace("\\", "\\\\").replace(",", "\\,")
            .replace("+", "\\+").replace("\"", "\\\"")

    private fun <T> java.util.Enumeration<T>.toList(): List<T> =
        buildList { while (hasMoreElements()) add(nextElement()) }
}
