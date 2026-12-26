package com.rustedkeyboard.tetherguard.data.local

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.util.Base64

class SecureStoreTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun registerTink() {
            AeadConfig.register()
        }

        private fun newJvmCipher(): AeadCipher {
            val handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)
            val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
            return TinkAeadCipher(aead)
        }
    }

    @Test
    fun encryptsPersistsAndReloadsCredentialsWithZeroPlaintextLeakage() {
        val backing = InMemoryKeyValueBacking()
        val cipher = newJvmCipher()
        val store = SecureStore(backing = backing, cipher = cipher)

        assertFalse(store.isPaired())
        assertNull(store.bearerToken())

        val secretToken = "tg_live_bearer_secret_9876543210abcdef"
        val secretTotp = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        val caPem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkq\n-----END CERTIFICATE-----"

        store.savePairingSession(
            parentId = "parent_mom",
            parentDisplayName = "Mom",
            parentRole = "admin",
            bearerToken = secretToken,
            tokenSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            tokenExpiresAt = 1800000000L,
            deviceLabel = "Pixel 9",
            primaryServerUrl = "https://guard.example.com",
            lanServerUrl = "https://192.168.1.50:8443",
            pinnedCaCertPem = caPem,
            pinnedCaSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            offlineTotpSecretBase32 = secretTotp,
        )

        assertTrue(store.isPaired())
        assertEquals(secretToken, store.bearerToken())

        // Verify raw persisted ciphertext never contains plaintext secrets.
        val rawStoredValues = backing.snapshot().values.joinToString("\n")
        assertTrue(rawStoredValues.isNotEmpty())
        assertFalse(rawStoredValues.contains(secretToken))
        assertFalse(rawStoredValues.contains(secretTotp))
        assertFalse(rawStoredValues.contains("MIIBIjANBgkq"))
        assertFalse(rawStoredValues.contains("guard.example.com"))

        // Re-open with a fresh SecureStore instance using the same keyset & backing.
        val reloadedStore = SecureStore(backing = backing, cipher = cipher)
        val loaded = reloadedStore.loadCredentials()
        assertEquals(secretToken, loaded.bearerToken)
        assertEquals("parent_mom", loaded.parentId)
        assertEquals("Mom", loaded.parentDisplayName)
        assertEquals("https://guard.example.com", loaded.primaryServerUrl)
        assertEquals("https://192.168.1.50:8443", loaded.lanServerUrl)
        assertEquals(caPem, loaded.pinnedCaCertPem)
        assertEquals(secretTotp, loaded.offlineTotpSecretBase32)
        assertEquals(6, loaded.offlineTotpDigits)
        assertEquals(30L, loaded.offlineTotpStepSecs)

        // Verify toString redacts all secret values.
        val redacted = loaded.toString()
        assertFalse(redacted.contains(secretToken))
        assertFalse(redacted.contains(secretTotp))
        assertFalse(redacted.contains("MIIBIjANBgkq"))
        assertTrue(redacted.contains("[REDACTED]"))
    }

    @Test
    fun detectsTamperedCiphertextAndWipesCleanlyOnClearAll() {
        val backing = InMemoryKeyValueBacking()
        val cipher = newJvmCipher()
        val store = SecureStore(backing = backing, cipher = cipher)

        store.saveCredentials(
            StoredCredentials(
                bearerToken = "secret-tok",
                primaryServerUrl = "https://guard.example.com",
            )
        )

        // Flip a bit in the decoded AEAD ciphertext/tag and confirm AEAD rejects it deterministically.
        val original = backing.readString(SecureStore.KEY_CREDENTIALS_V1)!!
        val tamperedBytes = Base64.getDecoder().decode(original)
        tamperedBytes[tamperedBytes.lastIndex] = (tamperedBytes.last().toInt() xor 0x01).toByte()
        backing.writeString(
            SecureStore.KEY_CREDENTIALS_V1,
            Base64.getEncoder().encodeToString(tamperedBytes),
        )

        assertThrows(SecureStoreException::class.java) {
            store.loadCredentials()
        }

        // Clearing wipes everything cleanly and resets paired state.
        store.clearAll()
        assertFalse(store.isPaired())
        assertNull(store.bearerToken())
        assertEquals(StoredCredentials(), store.loadCredentials())
    }
}
