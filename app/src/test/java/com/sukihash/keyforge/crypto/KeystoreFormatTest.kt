package com.sukihash.keyforge.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class KeystoreFormatTest {
    @Test
    fun recognizesSupportedExtensions() {
        assertEquals(KeystoreFormat.JKS, KeystoreFormat.fromFileName("release.jks"))
        assertEquals(KeystoreFormat.PKCS12, KeystoreFormat.fromFileName("release.p12"))
        assertEquals(KeystoreFormat.PKCS12, KeystoreFormat.fromFileName("release.pfx"))
        assertNull(KeystoreFormat.fromFileName("release.txt"))
    }
}
