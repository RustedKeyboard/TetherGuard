package com.rustedkeyboard.tetherguard.security

import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class TlsMaterials(
    val sslSocketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
)

/**
 * Builds an OkHttp-compatible [SSLSocketFactory] and [X509TrustManager] that trusts the
 * platform's system CA roots (for public WAN / Cloudflare Tunnel endpoints) alongside an
 * optional paired custom/self-signed CA certificate (for local LAN `guard-server` TLS),
 * with optional SHA-256 certificate fingerprint pinning.
 */
object CustomCaTrustHelper {
    private const val CERT_TYPE_X509 = "X.509"

    fun parsePemCertificates(pem: String): List<X509Certificate> {
        val trimmed = pem.trim()
        require(trimmed.isNotEmpty()) { "CA certificate PEM must not be blank" }
        val factory = CertificateFactory.getInstance(CERT_TYPE_X509)
        val certs = ByteArrayInputStream(trimmed.toByteArray(Charsets.UTF_8)).use { input ->
            factory.generateCertificates(input).filterIsInstance<X509Certificate>()
        }
        require(certs.isNotEmpty()) { "No valid X.509 certificates found in PEM input" }
        return certs
    }

    fun sha256FingerprintHex(certificate: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
        return digest.joinToString(separator = "") { b -> "%02x".format(b) }
    }

    fun normalizeFingerprint(raw: String): String {
        val cleaned = raw.trim()
            .replace(":", "")
            .replace("-", "")
            .replace(" ", "")
            .lowercase()
        require(cleaned.length == 64 && cleaned.all { it in '0'..'9' || it in 'a'..'f' }) {
            "SHA-256 certificate fingerprint must be 64 hexadecimal characters"
        }
        return cleaned
    }

    fun buildTlsMaterials(
        pinnedCaCertPem: String? = null,
        pinnedCaSha256: String? = null,
    ): TlsMaterials {
        val systemTrustManager = loadSystemTrustManager()
        val expectedPin = pinnedCaSha256?.trim()?.takeIf { it.isNotEmpty() }?.let(::normalizeFingerprint)
        val customCerts = pinnedCaCertPem?.trim()?.takeIf { it.isNotEmpty() }?.let(::parsePemCertificates)

        val trustManager: X509TrustManager = when {
            customCerts != null -> {
                val customTrustManager = buildCustomTrustManager(customCerts)
                val customFingerprints = customCerts.map(::sha256FingerprintHex).toSet()
                CompositePinnedTrustManager(
                    systemTrustManager = systemTrustManager,
                    customTrustManager = customTrustManager,
                    customCaFingerprints = customFingerprints,
                    expectedPinSha256 = expectedPin,
                )
            }
            expectedPin != null -> {
                SystemWithPinTrustManager(
                    systemTrustManager = systemTrustManager,
                    expectedPinSha256 = expectedPin,
                )
            }
            else -> systemTrustManager
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }
        return TlsMaterials(
            sslSocketFactory = sslContext.socketFactory,
            trustManager = trustManager,
        )
    }

    private fun loadSystemTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .firstOrNull()
            ?: throw IllegalStateException("No system X509TrustManager available")
    }

    private fun buildCustomTrustManager(certs: List<X509Certificate>): X509TrustManager {
        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            certs.forEachIndexed { idx, cert ->
                setCertificateEntry("tetherguard-ca-$idx", cert)
            }
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(keyStore)
        return factory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .firstOrNull()
            ?: throw IllegalStateException("Failed to initialize custom CA X509TrustManager")
    }
}

private class CompositePinnedTrustManager(
    private val systemTrustManager: X509TrustManager,
    private val customTrustManager: X509TrustManager,
    private val customCaFingerprints: Set<String>,
    private val expectedPinSha256: String?,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        systemTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) {
            throw CertificateException("Empty server certificate chain")
        }
        val customFailure = try {
            customTrustManager.checkServerTrusted(chain, authType)
            null
        } catch (e: CertificateException) {
            e
        }

        if (customFailure == null) {
            if (expectedPinSha256 != null) {
                val chainPins = chain.map(CustomCaTrustHelper::sha256FingerprintHex).toSet()
                val matches = expectedPinSha256 in chainPins || expectedPinSha256 in customCaFingerprints
                if (!matches) {
                    throw CertificateException("Server certificate chain did not match pinned CA SHA-256 fingerprint")
                }
            }
            return
        }

        // Fall back to system roots so WAN endpoints (e.g. Cloudflare Tunnel / Let's Encrypt)
        // continue validating normally while a private LAN CA is paired.
        try {
            systemTrustManager.checkServerTrusted(chain, authType)
        } catch (systemFailure: CertificateException) {
            systemFailure.addSuppressed(customFailure)
            throw systemFailure
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> {
        return customTrustManager.acceptedIssuers + systemTrustManager.acceptedIssuers
    }
}

private class SystemWithPinTrustManager(
    private val systemTrustManager: X509TrustManager,
    private val expectedPinSha256: String,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        systemTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) {
            throw CertificateException("Empty server certificate chain")
        }
        systemTrustManager.checkServerTrusted(chain, authType)
        val chainPins = chain.map(CustomCaTrustHelper::sha256FingerprintHex)
        if (expectedPinSha256 !in chainPins) {
            throw CertificateException("Server certificate chain did not match pinned SHA-256 fingerprint")
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = systemTrustManager.acceptedIssuers
}
