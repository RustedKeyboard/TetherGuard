package com.rustedkeyboard.tetherguard.data.local

import android.content.Context
import android.content.SharedPreferences
import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Encrypted local credential and connection state persisted inside [SecureStore].
 *
 * [toString] strictly redacts all secret fields so bearer tokens, TOTP secrets, and CA PEMs
 * cannot accidentally appear in crash reports or logcat output.
 */
@Serializable
data class StoredCredentials(
    @SerialName("bearer_token") val bearerToken: String? = null,
    @SerialName("token_sha256") val tokenSha256: String? = null,
    @SerialName("token_expires_at") val tokenExpiresAt: Long? = null,
    @SerialName("parent_id") val parentId: String? = null,
    @SerialName("parent_display_name") val parentDisplayName: String? = null,
    @SerialName("parent_role") val parentRole: String? = null,
    @SerialName("device_label") val deviceLabel: String? = null,
    @SerialName("primary_server_url") val primaryServerUrl: String? = null,
    @SerialName("lan_server_url") val lanServerUrl: String? = null,
    @SerialName("pinned_ca_cert_pem") val pinnedCaCertPem: String? = null,
    @SerialName("pinned_ca_sha256") val pinnedCaSha256: String? = null,
    @SerialName("offline_totp_secret_base32") val offlineTotpSecretBase32: String? = null,
    @SerialName("offline_totp_digits") val offlineTotpDigits: Int = 6,
    @SerialName("offline_totp_step_secs") val offlineTotpStepSecs: Long = 30L,
    @SerialName("biometric_grace_period_secs") val biometricGracePeriodSecs: Long = SecureStore.DEFAULT_BIOMETRIC_GRACE_PERIOD_SECS,
    @SerialName("confirm_before_lock") val confirmBeforeLock: Boolean = true,
    @SerialName("unified_push_distributor") val unifiedPushDistributor: String? = null,
    @SerialName("unified_push_endpoint") val unifiedPushEndpoint: String? = null,
    @SerialName("unified_push_token") val unifiedPushToken: String? = null,
    @SerialName("persistent_ws_enabled") val persistentWebSocketEnabled: Boolean = false,
    @SerialName("widget_require_biometric_confirm") val widgetRequireBiometricConfirm: Boolean = true,
    @SerialName("widget_selected_profile_ids") val widgetSelectedProfileIds: List<String> = emptyList(),
) {
    val isPaired: Boolean
        get() = !bearerToken.isNullOrBlank() &&
            (!primaryServerUrl.isNullOrBlank() || !lanServerUrl.isNullOrBlank())

    override fun toString(): String = buildString {
        append("StoredCredentials(")
        append("bearerToken=${if (bearerToken != null) "[REDACTED]" else "null"}, ")
        append("tokenSha256=${tokenSha256?.take(8)?.plus("...") ?: "null"}, ")
        append("tokenExpiresAt=$tokenExpiresAt, ")
        append("parentId=$parentId, ")
        append("parentDisplayName=$parentDisplayName, ")
        append("parentRole=$parentRole, ")
        append("deviceLabel=$deviceLabel, ")
        append("primaryServerUrl=$primaryServerUrl, ")
        append("lanServerUrl=$lanServerUrl, ")
        append("pinnedCaCertPem=${if (pinnedCaCertPem != null) "[REDACTED]" else "null"}, ")
        append("pinnedCaSha256=$pinnedCaSha256, ")
        append("offlineTotpSecretBase32=${if (offlineTotpSecretBase32 != null) "[REDACTED]" else "null"}, ")
        append("offlineTotpDigits=$offlineTotpDigits, ")
        append("offlineTotpStepSecs=$offlineTotpStepSecs, ")
        append("biometricGracePeriodSecs=$biometricGracePeriodSecs, ")
        append("confirmBeforeLock=$confirmBeforeLock, ")
        append("unifiedPushDistributor=$unifiedPushDistributor, ")
        append("unifiedPushEndpoint=${if (unifiedPushEndpoint != null) "[REDACTED]" else "null"}, ")
        append("unifiedPushToken=${if (unifiedPushToken != null) "[REDACTED]" else "null"}, ")
        append("persistentWebSocketEnabled=$persistentWebSocketEnabled, ")
        append("widgetRequireBiometricConfirm=$widgetRequireBiometricConfirm, ")
        append("widgetSelectedProfileIds=$widgetSelectedProfileIds")
        append(")")
    }
}

/**
 * Authenticated encryption primitive used by [SecureStore].
 */
interface AeadCipher {
    fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray
    fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray
}

/**
 * Tink-backed [AeadCipher] usable with both Android Keystore keysets and pure-JVM keysets.
 */
class TinkAeadCipher(private val aead: Aead) : AeadCipher {
    override fun encrypt(plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        return aead.encrypt(plaintext, associatedData)
    }

    override fun decrypt(ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
        return aead.decrypt(ciphertext, associatedData)
    }
}

/**
 * Persistent key-value backing for ciphertext blobs stored by [SecureStore].
 */
interface KeyValueBacking {
    fun readString(key: String): String?
    fun writeString(key: String, value: String)
    fun remove(key: String)
    fun clear()
}

class SharedPreferencesBacking(
    private val prefs: SharedPreferences,
) : KeyValueBacking {
    override fun readString(key: String): String? = prefs.getString(key, null)

    override fun writeString(key: String, value: String) {
        val committed = prefs.edit().putString(key, value).commit()
        check(committed) { "Failed to persist encrypted credential record to SharedPreferences" }
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).commit()
    }

    override fun clear() {
        prefs.edit().clear().commit()
    }
}

class InMemoryKeyValueBacking : KeyValueBacking {
    private val map = ConcurrentHashMap<String, String>()

    override fun readString(key: String): String? = map[key]

    override fun writeString(key: String, value: String) {
        map[key] = value
    }

    override fun remove(key: String) {
        map.remove(key)
    }

    override fun clear() {
        map.clear()
    }

    fun snapshot(): Map<String, String> = map.toMap()
}

class SecureStoreException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/**
 * Tink AEAD wrapper encrypting cached JSON columns inside `GuardDatabase` with per-column
 * domain-separated AADs so SQLite cache files contain zero plaintext parental-control data.
 */
class RoomPayloadCipher(private val cipher: AeadCipher) {
    fun encrypt(domain: String, plaintext: String): String {
        val aad = aadFor(domain)
        val raw = plaintext.toByteArray(Charsets.UTF_8)
        val ciphertext = try {
            cipher.encrypt(raw, aad)
        } catch (e: Exception) {
            throw SecureStoreException("Failed to encrypt Room cache payload ($domain)", e)
        } finally {
            raw.fill(0)
        }
        return ENCRYPTED_PREFIX + Base64.getEncoder().encodeToString(ciphertext)
    }

    fun decrypt(domain: String, stored: String): String {
        if (!stored.startsWith(ENCRYPTED_PREFIX)) {
            throw SecureStoreException("Unencrypted or invalid Room cache payload ($domain)")
        }
        val encoded = stored.substring(ENCRYPTED_PREFIX.length)
        val ciphertext = try {
            Base64.getDecoder().decode(encoded)
        } catch (e: IllegalArgumentException) {
            throw SecureStoreException("Corrupt Base64 Room cache payload ($domain)", e)
        }
        val plaintext = try {
            cipher.decrypt(ciphertext, aadFor(domain))
        } catch (e: Exception) {
            throw SecureStoreException("Failed to decrypt Room cache payload ($domain)", e)
        }
        return try {
            plaintext.toString(Charsets.UTF_8)
        } finally {
            plaintext.fill(0)
        }
    }

    companion object {
        const val ENCRYPTED_PREFIX = "enc:v1:"

        private fun aadFor(domain: String): ByteArray =
            "tetherguard:room_cache:v1:$domain".toByteArray(Charsets.UTF_8)
    }
}

/**
 * Android Keystore-backed encrypted credential store for TetherGuard.
 *
 * Encrypts the serialized [StoredCredentials] payload with AES-256-GCM and a domain-separated
 * AAD before writing Base64 ciphertext to private storage.
 */
class SecureStore(
    private val backing: KeyValueBacking,
    private val cipher: AeadCipher,
    private val json: Json = GuardJson,
) {
    private val lock = Any()
    private val _credentials = MutableStateFlow(readCredentialsLockedOrEmpty())
    val credentials: StateFlow<StoredCredentials> = _credentials.asStateFlow()

    fun loadCredentials(): StoredCredentials = synchronized(lock) {
        val loaded = readCredentialsStrictLocked()
        _credentials.value = loaded
        loaded
    }

    fun saveCredentials(credentials: StoredCredentials) = synchronized(lock) {
        val sanitized = credentials.copy(
            bearerToken = credentials.bearerToken?.trim()?.ifEmpty { null },
            primaryServerUrl = credentials.primaryServerUrl?.trim()?.ifEmpty { null },
            lanServerUrl = credentials.lanServerUrl?.trim()?.ifEmpty { null },
            pinnedCaCertPem = credentials.pinnedCaCertPem?.trim()?.ifEmpty { null },
            pinnedCaSha256 = credentials.pinnedCaSha256?.trim()?.ifEmpty { null },
            offlineTotpSecretBase32 = credentials.offlineTotpSecretBase32?.trim()?.ifEmpty { null },
        )
        val plaintext = json.encodeToString(sanitized).toByteArray(Charsets.UTF_8)
        val ciphertext = try {
            cipher.encrypt(plaintext, CREDENTIALS_AAD)
        } catch (e: Exception) {
            throw SecureStoreException("Failed to encrypt SecureStore credentials", e)
        } finally {
            plaintext.fill(0)
        }
        val encoded = Base64.getEncoder().encodeToString(ciphertext)
        backing.writeString(KEY_CREDENTIALS_V1, encoded)
        _credentials.value = sanitized
    }

    fun updateCredentials(transform: (StoredCredentials) -> StoredCredentials): StoredCredentials =
        synchronized(lock) {
            val current = readCredentialsStrictLocked()
            val updated = transform(current)
            saveCredentials(updated)
            updated
        }

    fun savePairingSession(
        parentId: String,
        parentDisplayName: String,
        parentRole: String,
        bearerToken: String,
        tokenSha256: String,
        tokenExpiresAt: Long,
        deviceLabel: String,
        primaryServerUrl: String?,
        lanServerUrl: String? = null,
        pinnedCaCertPem: String? = null,
        pinnedCaSha256: String? = null,
        offlineTotpSecretBase32: String? = null,
        offlineTotpDigits: Int = 6,
        offlineTotpStepSecs: Long = 30L,
    ): StoredCredentials = updateCredentials { existing ->
        existing.copy(
            bearerToken = bearerToken,
            tokenSha256 = tokenSha256,
            tokenExpiresAt = tokenExpiresAt,
            parentId = parentId,
            parentDisplayName = parentDisplayName,
            parentRole = parentRole,
            deviceLabel = deviceLabel,
            primaryServerUrl = primaryServerUrl ?: existing.primaryServerUrl,
            lanServerUrl = lanServerUrl ?: existing.lanServerUrl,
            pinnedCaCertPem = pinnedCaCertPem ?: existing.pinnedCaCertPem,
            pinnedCaSha256 = pinnedCaSha256 ?: existing.pinnedCaSha256,
            offlineTotpSecretBase32 = offlineTotpSecretBase32 ?: existing.offlineTotpSecretBase32,
            offlineTotpDigits = offlineTotpDigits,
            offlineTotpStepSecs = offlineTotpStepSecs,
        )
    }

    fun updateServerUrls(primaryServerUrl: String?, lanServerUrl: String?): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(
                primaryServerUrl = primaryServerUrl,
                lanServerUrl = lanServerUrl,
            )
        }

    fun savePinnedCa(certPem: String?, sha256Fingerprint: String?): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(
                pinnedCaCertPem = certPem,
                pinnedCaSha256 = sha256Fingerprint,
            )
        }

    fun saveOfflineTotp(
        secretBase32: String?,
        digits: Int = 6,
        stepSecs: Long = 30L,
    ): StoredCredentials = updateCredentials { existing ->
        existing.copy(
            offlineTotpSecretBase32 = secretBase32,
            offlineTotpDigits = digits,
            offlineTotpStepSecs = stepSecs,
        )
    }

    fun updateBiometricGracePeriodSecs(gracePeriodSecs: Long): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(biometricGracePeriodSecs = gracePeriodSecs.coerceAtLeast(0L))
        }

    fun updateConfirmBeforeLock(confirm: Boolean): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(confirmBeforeLock = confirm)
        }

    fun saveUnifiedPushState(
        distributor: String?,
        endpoint: String?,
        token: String? = null,
        preserveExistingToken: Boolean = true,
    ): StoredCredentials = updateCredentials { existing ->
        val cleanDist = distributor?.trim()?.ifEmpty { null }
        if (cleanDist == null) {
            existing.copy(
                unifiedPushDistributor = null,
                unifiedPushEndpoint = null,
                unifiedPushToken = null,
            )
        } else {
            val resolvedToken = token?.trim()?.ifEmpty { null }
                ?: if (preserveExistingToken) existing.unifiedPushToken else null
            existing.copy(
                unifiedPushDistributor = cleanDist,
                unifiedPushEndpoint = endpoint?.trim()?.ifEmpty { null },
                unifiedPushToken = resolvedToken,
            )
        }
    }

    fun updatePersistentWebSocketEnabled(enabled: Boolean): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(persistentWebSocketEnabled = enabled)
        }

    fun updateWidgetRequireBiometricConfirm(require: Boolean): StoredCredentials =
        updateCredentials { existing ->
            existing.copy(widgetRequireBiometricConfirm = require)
        }

    fun updateWidgetSelectedProfileIds(profileIds: List<String>): StoredCredentials =
        updateCredentials { existing ->
            val cleaned = profileIds.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            existing.copy(widgetSelectedProfileIds = cleaned)
        }

    fun createRoomPayloadCipher(): RoomPayloadCipher = RoomPayloadCipher(cipher)

    fun bearerToken(): String? = synchronized(lock) { _credentials.value.bearerToken }

    fun isPaired(): Boolean = synchronized(lock) { _credentials.value.isPaired }

    fun clearAll() = synchronized(lock) {
        backing.clear()
        _credentials.value = StoredCredentials()
    }

    private fun readCredentialsLockedOrEmpty(): StoredCredentials = try {
        readCredentialsStrictLocked()
    } catch (_: SecureStoreException) {
        StoredCredentials()
    }

    private fun readCredentialsStrictLocked(): StoredCredentials {
        val encoded = backing.readString(KEY_CREDENTIALS_V1) ?: return StoredCredentials()
        val ciphertext = try {
            Base64.getDecoder().decode(encoded)
        } catch (e: IllegalArgumentException) {
            throw SecureStoreException("Corrupt Base64 payload in SecureStore", e)
        }
        val plaintext = try {
            cipher.decrypt(ciphertext, CREDENTIALS_AAD)
        } catch (e: Exception) {
            throw SecureStoreException("Failed to decrypt SecureStore payload (tampered or key mismatch)", e)
        }
        return try {
            json.decodeFromString<StoredCredentials>(plaintext.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw SecureStoreException("Failed to deserialize SecureStore credentials", e)
        } finally {
            plaintext.fill(0)
        }
    }

    companion object {
        const val DEFAULT_BIOMETRIC_GRACE_PERIOD_SECS = 60L
        internal const val KEY_CREDENTIALS_V1 = "credentials_v1"
        private const val DATA_PREFS_NAME = "tetherguard_secure_store_data"
        private const val KEYSET_NAME = "tetherguard_master_keyset"
        private const val KEYSET_PREFS_NAME = "tetherguard_secure_store_keyset"
        private const val MASTER_KEY_URI = "android-keystore://tetherguard_secure_store_master_v1"
        private val CREDENTIALS_AAD = "tetherguard:secure_store:v1:credentials".toByteArray(Charsets.UTF_8)

        /**
         * Create a production Android [SecureStore] backed by Tink AES-256-GCM with its keyset
         * encrypted by an `AndroidKeyStore` master key.
         */
        fun createAndroid(context: Context): SecureStore {
            val appContext = context.applicationContext
            AeadConfig.register()
            val keysetHandle = AndroidKeysetManager.Builder()
                .withSharedPref(appContext, KEYSET_NAME, KEYSET_PREFS_NAME)
                .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
                .withMasterKeyUri(MASTER_KEY_URI)
                .build()
                .keysetHandle
            val aead = keysetHandle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
            val dataPrefs = appContext.getSharedPreferences(DATA_PREFS_NAME, Context.MODE_PRIVATE)
            return SecureStore(
                backing = SharedPreferencesBacking(dataPrefs),
                cipher = TinkAeadCipher(aead),
            )
        }
    }
}
