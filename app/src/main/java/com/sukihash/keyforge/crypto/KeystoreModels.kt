package com.sukihash.keyforge.crypto

data class GenerateKeystoreRequest(
    val alias: String,
    val keystorePassword: CharArray,
    val keyPassword: CharArray = keystorePassword.copyOf(),
    val format: KeystoreFormat = KeystoreFormat.PKCS12,
    val keySize: Int = 3072,
    val validityDays: Long = 10_000,
    val commonName: String = "KeyForge User",
    val organization: String = "KeyForge"
)

data class KeystoreEntryInfo(
    val alias: String,
    val isKeyEntry: Boolean,
    val subject: String?,
    val issuer: String?,
    val serialNumber: String?,
    val notBeforeMillis: Long?,
    val notAfterMillis: Long?,
    val sha256Fingerprint: String?
)

data class KeystoreInspection(
    val format: KeystoreFormat,
    val entries: List<KeystoreEntryInfo>
)
