package com.rustedkeyboard.tetherguard.data.local

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import kotlinx.coroutines.test.runTest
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

    @Test
    fun roomPayloadCipherEncryptsRoomCacheColumnsWithDomainSeparation() = runTest {
        val cipher = RoomPayloadCipher(newJvmCipher())
        val secretJson = """{"secret":"kid-maya-laptop"}"""
        val encrypted = cipher.encrypt("overview:overview", secretJson)

        assertTrue(encrypted.startsWith(RoomPayloadCipher.ENCRYPTED_PREFIX))
        assertFalse(encrypted.contains("kid-maya-laptop"))
        assertEquals(secretJson, cipher.decrypt("overview:overview", encrypted))

        // Wrong domain AAD must fail authentication.
        assertThrows(SecureStoreException::class.java) {
            cipher.decrypt("alerts:alerts", encrypted)
        }
        // Legacy plaintext JSON must be rejected.
        assertThrows(SecureStoreException::class.java) {
            cipher.decrypt("overview:overview", secretJson)
        }
        // Tampered ciphertext must fail authentication.
        val raw = Base64.getDecoder().decode(encrypted.removePrefix(RoomPayloadCipher.ENCRYPTED_PREFIX))
        raw[raw.lastIndex] = (raw.last().toInt() xor 0x01).toByte()
        assertThrows(SecureStoreException::class.java) {
            cipher.decrypt("overview:overview", RoomPayloadCipher.ENCRYPTED_PREFIX + Base64.getEncoder().encodeToString(raw))
        }

        // Roundtrip through RoomOverviewCacheStore with a fake DAO and verify stored DB row is encrypted.
        var row: OverviewCacheEntity? = null
        val fakeDao = object : OverviewCacheDao {
            override suspend fun load(id: Int): OverviewCacheEntity? = row
            override suspend fun upsert(entity: OverviewCacheEntity) {
                row = entity
            }
            override suspend fun clear() {
                row = null
            }
        }
        val cacheStore = RoomOverviewCacheStore(fakeDao, cipher)
        val snapshot = CachedOverviewSnapshot(
            overview = OverviewResponse(
                policyRevisionId = "rev-secret-42",
                signingPubkeyHex = "aa",
            ),
            tamperMachineIds = setOf("secret-pc-name"),
            installModeExpiriesEpoch = mapOf("secret-kid" to 1_900_000_000L),
            updatedAtMs = 1234L,
        )
        cacheStore.save(snapshot)

        val stored = row!!
        assertTrue(stored.overviewJson.startsWith(RoomPayloadCipher.ENCRYPTED_PREFIX))
        assertFalse(stored.overviewJson.contains("rev-secret-42"))
        assertFalse(stored.tamperMachineIdsJson.contains("secret-pc-name"))
        assertFalse(stored.installModeExpiriesJson.contains("secret-kid"))

        val reloaded = cacheStore.load()!!
        assertEquals("rev-secret-42", reloaded.overview.policyRevisionId)
        assertEquals(setOf("secret-pc-name"), reloaded.tamperMachineIds)
        assertEquals(mapOf("secret-kid" to 1_900_000_000L), reloaded.installModeExpiriesEpoch)
    }
}
