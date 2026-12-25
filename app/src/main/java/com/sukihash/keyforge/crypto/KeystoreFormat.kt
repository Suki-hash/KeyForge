package com.sukihash.keyforge.crypto

enum class KeystoreFormat(val fileExtension: String, val displayName: String) {
    JKS("jks", "JKS"),
    PKCS12("p12", "PKCS12");

    companion object {
        fun fromFileName(name: String): KeystoreFormat? = when (name.substringAfterLast('.', "").lowercase()) {
            "jks" -> JKS
            "p12", "pfx", "pkcs12" -> PKCS12
            else -> null
        }
    }
}
