package com.rustedkeyboard.tetherguard.data.repo

import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.security.CustomCaTrustHelper
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Validated pairing parameters extracted from a `guard-server` QR code or manual entry form.
 *
 * [toString] strictly redacts secret fields ([pairingToken], [caCertPem], [offlineTotpSecretBase32]).
 */
data class PairingPayload(
    val publicUrl: String,
    val lanUrl: String? = null,
    val pairingToken: String,
    val caSha256: String? = null,
    val caCertPem: String? = null,
    val offlineTotpSecretBase32: String? = null,
    val offlineTotpDigits: Int = 6,
    val offlineTotpStepSecs: Long = 30L,
) {
    override fun toString(): String = buildString {
        append("PairingPayload(")
        append("publicUrl=$publicUrl, ")
        append("lanUrl=$lanUrl, ")
        append("pairingToken=[REDACTED], ")
        append("caSha256=$caSha256, ")
        append("caCertPem=${if (caCertPem != null) "[REDACTED]" else "null"}, ")
        append("offlineTotpSecretBase32=${if (offlineTotpSecretBase32 != null) "[REDACTED]" else "null"}, ")
        append("offlineTotpDigits=$offlineTotpDigits, ")
        append("offlineTotpStepSecs=$offlineTotpStepSecs")
        append(")")
    }
}

class PairingPayloadException(message: String, cause: Throwable? = null) :
    IllegalArgumentException(message, cause)

data class ParsedTotpUri(
    val secretBase32: String,
    val digits: Int = 6,
    val stepSecs: Long = 30L,
)

/**
 * Pure-Kotlin parser for TetherGuard pairing QR payloads and manual form inputs.
 *
 * Supports:
 * 1. Live `guard-server` URI format:
 *    `tetherguard://pair?server=<https-url>&token=<one-time-token>[&lan_url=...][&ca_sha256=...][&ca_pem=...][&totp_uri=...]`
 * 2. JSON object payload format:
 *    `{"public_url":"https://...","lan_url":"https://...","pairing_token":"...","ca_sha256":"...","ca_pem":"...","totp_uri":"otpauth://..."}`
 */
object PairingPayloadParser {
    private val BASE32_REGEX = Regex("^[A-Z2-7]+=*$")

    fun parse(raw: String, requireHttps: Boolean = true): PairingPayload {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw PairingPayloadException("Pairing payload is empty")
        }
        return when {
            trimmed.startsWith("{") -> parseJson(trimmed, requireHttps)
            trimmed.startsWith("tetherguard://", ignoreCase = true) -> parseUri(trimmed, requireHttps)
            else -> throw PairingPayloadException(
                "Unsupported QR code format. Expected a TetherGuard pairing QR (tetherguard://pair?...)."
            )
        }
    }

    fun fromManualInput(
        publicUrl: String,
        pairingToken: String,
        lanUrl: String? = null,
        caSha256: String? = null,
        caCertPem: String? = null,
        totpUriOrSecret: String? = null,
        requireHttps: Boolean = true,
    ): PairingPayload {
        return buildValidatedPayload(
            rawPublicUrl = publicUrl,
            rawLanUrl = lanUrl,
            rawToken = pairingToken,
            rawCaSha256 = caSha256,
            rawCaPem = caCertPem,
            rawTotpUri = totpUriOrSecret?.takeIf { it.trim().startsWith("otpauth://", ignoreCase = true) },
            rawTotpSecret = totpUriOrSecret?.takeUnless { it.trim().startsWith("otpauth://", ignoreCase = true) },
            requireHttps = requireHttps,
        )
    }

    fun parseOtpAuthUri(rawUri: String): ParsedTotpUri {
        val trimmed = rawUri.trim()
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw PairingPayloadException("Invalid otpauth URI", e)
        }
        if (!uri.scheme.equals("otpauth", ignoreCase = true) ||
            !uri.host.equals("totp", ignoreCase = true)
        ) {
            throw PairingPayloadException("Offline TOTP URI must use the otpauth://totp/ scheme")
        }
        val params = parseQueryParams(uri.rawQuery.orEmpty())
        val rawSecret = params["secret"]?.trim()?.uppercase()?.replace(" ", "")?.replace("-", "")
            ?: throw PairingPayloadException("Offline TOTP URI is missing required 'secret' parameter")
        validateBase32Secret(rawSecret)

        val digits = params["digits"]?.trim()?.takeIf { it.isNotEmpty() }?.let { d ->
            d.toIntOrNull()?.takeIf { it in 6..8 }
                ?: throw PairingPayloadException("Offline TOTP 'digits' must be between 6 and 8")
        } ?: 6

        val period = params["period"]?.trim()?.takeIf { it.isNotEmpty() }?.let { p ->
            p.toLongOrNull()?.takeIf { it in 10L..300L }
                ?: throw PairingPayloadException("Offline TOTP 'period' must be between 10 and 300 seconds")
        } ?: 30L

        return ParsedTotpUri(
            secretBase32 = rawSecret,
            digits = digits,
            stepSecs = period,
        )
    }

    private fun parseUri(raw: String, requireHttps: Boolean): PairingPayload {
        val uri = try {
            URI(raw)
        } catch (e: Exception) {
            throw PairingPayloadException("Malformed TetherGuard pairing URI", e)
        }
        val action = uri.host?.lowercase() ?: uri.authority?.lowercase()
        if (action != "pair") {
            throw PairingPayloadException("Unsupported TetherGuard URI action '$action' (expected 'pair')")
        }
        val params = parseQueryParams(uri.rawQuery.orEmpty())
        return buildValidatedPayload(
            rawPublicUrl = params.firstNonBlank("public_url", "server", "url"),
            rawLanUrl = params.firstNonBlank("lan_url", "lan"),
            rawToken = params.firstNonBlank("pairing_token", "token"),
            rawCaSha256 = params.firstNonBlank("ca_sha256", "ca_fingerprint", "ca_pin", "pinned_ca_sha256"),
            rawCaPem = params.firstNonBlank("ca_pem", "ca_cert_pem", "pinned_ca_cert_pem"),
            rawTotpUri = params.firstNonBlank("totp_uri", "otpauth_uri", "otpauth", "totp"),
            rawTotpSecret = params.firstNonBlank("offline_totp_secret_base32", "totp_secret"),
            requireHttps = requireHttps,
        )
    }

    private fun parseJson(raw: String, requireHttps: Boolean): PairingPayload {
        val element = try {
            GuardJson.parseToJsonElement(raw)
        } catch (e: Exception) {
            throw PairingPayloadException("Malformed JSON pairing payload", e)
        }
        val obj = element as? JsonObject
            ?: throw PairingPayloadException("JSON pairing payload must be a JSON object")

        val fields = obj.entries.associate { (k, v) ->
            k.lowercase() to (v as? JsonPrimitive)?.contentOrNull
        }
        return buildValidatedPayload(
            rawPublicUrl = fields.firstNonBlank("public_url", "server", "server_url", "url"),
            rawLanUrl = fields.firstNonBlank("lan_url", "lan"),
            rawToken = fields.firstNonBlank("pairing_token", "token"),
            rawCaSha256 = fields.firstNonBlank("ca_sha256", "ca_fingerprint", "ca_pin", "pinned_ca_sha256"),
            rawCaPem = fields.firstNonBlank("ca_pem", "ca_cert_pem", "pinned_ca_cert_pem"),
            rawTotpUri = fields.firstNonBlank("totp_uri", "otpauth_uri", "otpauth", "totp"),
            rawTotpSecret = fields.firstNonBlank("offline_totp_secret_base32", "totp_secret"),
            requireHttps = requireHttps,
        )
    }

    private fun buildValidatedPayload(
        rawPublicUrl: String?,
        rawLanUrl: String?,
        rawToken: String?,
        rawCaSha256: String?,
        rawCaPem: String?,
        rawTotpUri: String?,
        rawTotpSecret: String?,
        requireHttps: Boolean,
    ): PairingPayload {
        val publicUrl = normalizeAndValidateUrl(rawPublicUrl, label = "Server URL", required = true, requireHttps = requireHttps)!!
        val lanUrl = normalizeAndValidateUrl(rawLanUrl, label = "LAN URL", required = false, requireHttps = requireHttps)

        val token = rawToken?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw PairingPayloadException("Pairing token is required")
        if (token.any { it.isWhitespace() }) {
            throw PairingPayloadException("Pairing token must not contain whitespace")
        }

        val normalizedPin = rawCaSha256?.trim()?.takeIf { it.isNotEmpty() }?.let { pin ->
            try {
                CustomCaTrustHelper.normalizeFingerprint(pin)
            } catch (e: IllegalArgumentException) {
                throw PairingPayloadException(e.message ?: "Invalid CA SHA-256 fingerprint", e)
            }
        }

        val normalizedPem = rawCaPem?.trim()?.takeIf { it.isNotEmpty() }?.let(::decodeAndValidatePem)

        val parsedTotp = when {
            !rawTotpUri.isNullOrBlank() -> parseOtpAuthUri(rawTotpUri)
            !rawTotpSecret.isNullOrBlank() -> {
                val cleaned = rawTotpSecret.trim().uppercase().replace(" ", "").replace("-", "")
                validateBase32Secret(cleaned)
                ParsedTotpUri(secretBase32 = cleaned)
            }
            else -> null
        }

        return PairingPayload(
            publicUrl = publicUrl,
            lanUrl = lanUrl,
            pairingToken = token,
            caSha256 = normalizedPin,
            caCertPem = normalizedPem,
            offlineTotpSecretBase32 = parsedTotp?.secretBase32,
            offlineTotpDigits = parsedTotp?.digits ?: 6,
            offlineTotpStepSecs = parsedTotp?.stepSecs ?: 30L,
        )
    }

    private fun normalizeAndValidateUrl(
        raw: String?,
        label: String,
        required: Boolean,
        requireHttps: Boolean,
    ): String? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() }
        if (trimmed == null) {
            if (required) throw PairingPayloadException("$label is required")
            return null
        }
        val parsed = trimmed.toHttpUrlOrNull()
            ?: throw PairingPayloadException("Invalid $label format")
        if (requireHttps && !parsed.isHttps) {
            throw PairingPayloadException("Cleartext HTTP is not permitted for $label; use HTTPS")
        }
        return parsed.toString().trimEnd('/')
    }

    private fun decodeAndValidatePem(raw: String): String {
        val candidate = if (raw.contains("-----BEGIN CERTIFICATE-----")) {
            raw
        } else {
            val decoded = try {
                String(Base64.getDecoder().decode(raw), StandardCharsets.UTF_8)
            } catch (e: IllegalArgumentException) {
                throw PairingPayloadException("CA certificate must be a valid PEM or Base64-encoded PEM", e)
            }
            decoded
        }
        try {
            CustomCaTrustHelper.parsePemCertificates(candidate)
        } catch (e: Exception) {
            throw PairingPayloadException("Invalid X.509 CA certificate PEM", e)
        }
        return candidate.trim()
    }

    private fun validateBase32Secret(secret: String) {
        if (secret.length < 16 || !BASE32_REGEX.matches(secret)) {
            throw PairingPayloadException("Offline TOTP secret must be a valid Base32 string (at least 16 characters)")
        }
    }

    private fun parseQueryParams(rawQuery: String): Map<String, String> {
        if (rawQuery.isBlank()) return emptyMap()
        val result = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isBlank()) continue
            val idx = pair.indexOf('=')
            val rawKey = if (idx >= 0) pair.substring(0, idx) else pair
            val rawVal = if (idx >= 0) pair.substring(idx + 1) else ""
            val key = urlDecode(rawKey).trim().lowercase()
            val value = urlDecode(rawVal)
            if (key.isNotEmpty()) {
                result[key] = value
            }
        }
        return result
    }

    private fun urlDecode(raw: String): String {
        return try {
            URLDecoder.decode(raw, StandardCharsets.UTF_8.name())
        } catch (_: Exception) {
            raw
        }
    }

    private fun Map<String, String?>.firstNonBlank(vararg keys: String): String? {
        for (key in keys) {
            val value = this[key]?.trim()
            if (!value.isNullOrEmpty()) return value
        }
        return null
    }
}
