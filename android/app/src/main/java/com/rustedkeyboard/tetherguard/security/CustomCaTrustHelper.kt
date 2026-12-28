package com.rustedkeyboard.tetherguard.security

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.io.ByteArrayInputStream
import java.net.Socket
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

data class TlsMaterials(
    val sslSocketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
)

/**
 * Builds an OkHttp-compatible [SSLSocketFactory] and [X509TrustManager] with strict per-endpoint
 * TLS trust isolation:
 *
 * - A pinned/private LAN CA is trusted **only** for the paired LAN `(host, port)` origin and
 *   never falls back to platform system roots.
 * - WAN endpoints validate **only** against platform system roots (or an explicit WAN override in
 *   tests) and never trust a private LAN CA.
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

    /**
     * Strict single-policy TLS materials:
     * - If [pinnedCaCertPem] is supplied, validates **exclusively** against that CA (no system fallback).
     * - If only [pinnedCaSha256] is supplied, validates against system roots plus SHA-256 pin match.
     * - Otherwise uses platform system roots.
     */
    fun buildTlsMaterials(
        pinnedCaCertPem: String? = null,
        pinnedCaSha256: String? = null,
    ): TlsMaterials {
        val expectedPin = pinnedCaSha256?.trim()?.takeIf { it.isNotEmpty() }?.let(::normalizeFingerprint)
        val customCerts = pinnedCaCertPem?.trim()?.takeIf { it.isNotEmpty() }?.let(::parsePemCertificates)

        val trustManager: X509TrustManager = when {
            customCerts != null -> {
                PinnedCaOnlyTrustManager(
                    customTrustManager = buildCustomTrustManager(customCerts),
                    customCaFingerprints = customCerts.map(::sha256FingerprintHex).toSet(),
                    expectedPinSha256 = expectedPin,
                )
            }
            expectedPin != null -> {
                SystemWithPinTrustManager(
                    systemTrustManager = loadSystemTrustManager(),
                    expectedPinSha256 = expectedPin,
                )
            }
            else -> loadSystemTrustManager()
        }

        return wrapTrustManager(trustManager)
    }

    /**
     * Endpoint-scoped TLS materials separating trust between a pinned LAN origin and a WAN origin.
     *
     * When both distinct `primaryUrl` and `lanUrl` are configured alongside a custom CA or pin,
     * the custom CA/pin applies exclusively to `lanUrl`'s `(host, port)` origin with zero fallback
     * to system roots, while `primaryUrl` validates exclusively against system roots (or
     * [wanTrustManagerOverride] in unit tests).
     */
    fun buildEndpointScopedTlsMaterials(
        primaryUrl: String?,
        lanUrl: String?,
        pinnedCaCertPem: String? = null,
        pinnedCaSha256: String? = null,
        wanTrustManagerOverride: X509TrustManager? = null,
    ): TlsMaterials {
        val hasPin = !pinnedCaCertPem.isNullOrBlank() || !pinnedCaSha256.isNullOrBlank()
        val lanOrigin = lanUrl?.trim()?.takeIf { it.isNotEmpty() }?.toHttpUrlOrNull()
            ?.let { it.host.lowercase() to it.port }
        val primaryOrigin = primaryUrl?.trim()?.takeIf { it.isNotEmpty() }?.toHttpUrlOrNull()
            ?.let { it.host.lowercase() to it.port }

        if (lanOrigin != null && primaryOrigin != null && lanOrigin != primaryOrigin && hasPin) {
            val lanTm = buildTlsMaterials(
                pinnedCaCertPem = pinnedCaCertPem,
                pinnedCaSha256 = pinnedCaSha256,
            ).trustManager
            val wanTm = wanTrustManagerOverride ?: loadSystemTrustManager()
            return wrapTrustManager(
                EndpointScopedTrustManager(
                    pinnedOrigin = lanOrigin,
                    pinnedTrustManager = lanTm,
                    wanTrustManager = wanTm,
                )
            )
        }

        if (!hasPin && wanTrustManagerOverride != null) {
            return wrapTrustManager(wanTrustManagerOverride)
        }
        return buildTlsMaterials(
            pinnedCaCertPem = pinnedCaCertPem,
            pinnedCaSha256 = pinnedCaSha256,
        )
    }

    private fun wrapTrustManager(trustManager: X509TrustManager): TlsMaterials {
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

private class PinnedCaOnlyTrustManager(
    private val customTrustManager: X509TrustManager,
    private val customCaFingerprints: Set<String>,
    private val expectedPinSha256: String?,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        customTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        if (chain.isNullOrEmpty()) {
            throw CertificateException("Empty server certificate chain")
        }
        // Strictly validate against the pinned CA only; never fall back to system roots.
        customTrustManager.checkServerTrusted(chain, authType)
        if (expectedPinSha256 != null) {
            val chainPins = chain.map(CustomCaTrustHelper::sha256FingerprintHex).toSet()
            val matches = expectedPinSha256 in chainPins || expectedPinSha256 in customCaFingerprints
            if (!matches) {
                throw CertificateException("Server certificate chain did not match pinned CA SHA-256 fingerprint")
            }
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = customTrustManager.acceptedIssuers
}

private class EndpointScopedTrustManager(
    private val pinnedOrigin: Pair<String, Int>,
    private val pinnedTrustManager: X509TrustManager,
    private val wanTrustManager: X509TrustManager,
) : X509ExtendedTrustManager() {

    private fun delegateFor(host: String?, port: Int): X509TrustManager {
        val normalizedHost = host?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        return if (normalizedHost != null && (normalizedHost to port) == pinnedOrigin) {
            pinnedTrustManager
        } else {
            wanTrustManager
        }
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        wanTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) {
        wanTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) {
        wanTrustManager.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        throw CertificateException("Endpoint-scoped TLS verification requires peer host context")
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ) {
        val sslSocket = socket as? SSLSocket
            ?: throw CertificateException("Expected SSLSocket for endpoint-scoped TLS verification")
        val peerHost = sslSocket.handshakeSession?.peerHost ?: sslSocket.inetAddress?.hostAddress
        delegateFor(peerHost, sslSocket.port).checkServerTrusted(chain, authType)
    }

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ) {
        if (engine == null) {
            throw CertificateException("Expected SSLEngine for endpoint-scoped TLS verification")
        }
        delegateFor(engine.peerHost, engine.peerPort).checkServerTrusted(chain, authType)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> {
        return wanTrustManager.acceptedIssuers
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
