package com.sukihash.keyforge.crypto

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreManagerTest {
    @Test
    fun createsAndReopensPkcs12Keystore() {
        val directory = createTempDir(prefix = "keyforge-test-")
        try {
            val file = File(directory, "test.p12")
            val manager = KeystoreManager()
            val result = manager.generate(
                file,
                GenerateKeystoreRequest(
                    alias = "test-key",
                    keystorePassword = "test-password".toCharArray(),
                    format = KeystoreFormat.PKCS12,
                    keySize = 2048,
                    validityDays = 30
                )
            )

            assertTrue(result.isSuccess)
            assertTrue(file.isFile)
            val inspection = manager.inspect(file, "test-password".toCharArray()).getOrThrow()
            assertEquals(KeystoreFormat.PKCS12, inspection.format)
            assertEquals(1, inspection.entries.size)
            assertEquals("test-key", inspection.entries.single().alias)
            assertTrue(inspection.entries.single().isKeyEntry)
            assertTrue(inspection.entries.single().sha256Fingerprint?.isNotBlank() == true)
        } finally {
            directory.deleteRecursively()
        }
    }
}
