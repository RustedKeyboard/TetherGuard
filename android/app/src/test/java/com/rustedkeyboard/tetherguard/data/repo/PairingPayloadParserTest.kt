package com.rustedkeyboard.tetherguard.data.repo

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.rustedkeyboard.tetherguard.security.CustomCaTrustHelper
import com.rustedkeyboard.tetherguard.ui.pairing.QrCodeDecoder
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

class PairingPayloadParserTest {

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name())

    @Test
    fun parsesLiveGuardServerPairingUri() {
        // Exact format emitted by `crates/guard-server/src/auth.rs::start_mobile_pairing`
        val raw = "tetherguard://pair?server=https%3A%2F%2Fguard.example.com%2F&token=deadbeef0123456789abcdef"

        val parsed = PairingPayloadParser.parse(raw)

        assertEquals("https://guard.example.com", parsed.publicUrl)
        assertNull(parsed.lanUrl)
        assertEquals("deadbeef0123456789abcdef", parsed.pairingToken)
        assertNull(parsed.caSha256)
        assertNull(parsed.caCertPem)
        assertNull(parsed.offlineTotpSecretBase32)
        assertEquals(6, parsed.offlineTotpDigits)
        assertEquals(30L, parsed.offlineTotpStepSecs)
    }

    @Test
    fun parsesExtendedUriWithLanCaPinBase64PemAndTotpUri() {
        val ca = HeldCertificate.Builder()
            .certificateAuthority(0)
            .commonName("Household Test CA")
            .build()
        val pem = ca.certificatePem()
        val pemB64 = Base64.getEncoder().encodeToString(pem.toByteArray(StandardCharsets.UTF_8))
        val fingerprint = CustomCaTrustHelper.sha256FingerprintHex(ca.certificate)
        val colonFingerprint = fingerprint.uppercase().chunked(2).joinToString(":")
        val totpUri = "otpauth://totp/TetherGuard-Offline:FamilyOverride?secret=JBSWY3DPEHPK3PXPJBSWY3DP&issuer=TetherGuard-Offline&digits=8&period=60"

        val raw = buildString {
            append("tetherguard://pair?")
            append("public_url=${urlEncode("https://guard.example.com/app/")}")
            append("&lan_url=${urlEncode("https://192.168.1.50:8443")}")
            append("&pairing_token=one-time-tok-999")
            append("&ca_fingerprint=${urlEncode(colonFingerprint)}")
            append("&ca_pem=${urlEncode(pemB64)}")
            append("&totp_uri=${urlEncode(totpUri)}")
        }

        val parsed = PairingPayloadParser.parse(raw)

        assertEquals("https://guard.example.com/app", parsed.publicUrl)
        assertEquals("https://192.168.1.50:8443", parsed.lanUrl)
        assertEquals("one-time-tok-999", parsed.pairingToken)
        assertEquals(fingerprint, parsed.caSha256)
        assertEquals(pem.trim(), parsed.caCertPem)
        assertEquals("JBSWY3DPEHPK3PXPJBSWY3DP", parsed.offlineTotpSecretBase32)
        assertEquals(8, parsed.offlineTotpDigits)
        assertEquals(60L, parsed.offlineTotpStepSecs)

        // Secret redaction in toString()
        val rendered = parsed.toString()
        assertFalse(rendered.contains("one-time-tok-999"))
        assertFalse(rendered.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(rendered.contains("BEGIN CERTIFICATE"))
        assertTrue(rendered.contains("[REDACTED]"))
    }

    @Test
    fun parsesJsonPayloadFormat() {
        val pin = "a1b2c3d4".repeat(8)
        val raw = """
            {
              "public_url": "https://guard.home.example/",
              "lan_url": "https://10.0.0.15:8443/",
              "pairing_token": "tok_json_12345",
              "ca_sha256": "$pin",
              "totp_uri": "otpauth://totp/TetherGuard:Override?secret=MFRGGZDFMZTWQ2LK"
            }
        """.trimIndent()

        val parsed = PairingPayloadParser.parse(raw)

        assertEquals("https://guard.home.example", parsed.publicUrl)
        assertEquals("https://10.0.0.15:8443", parsed.lanUrl)
        assertEquals("tok_json_12345", parsed.pairingToken)
        assertEquals(pin, parsed.caSha256)
        assertEquals("MFRGGZDFMZTWQ2LK", parsed.offlineTotpSecretBase32)
        assertEquals(6, parsed.offlineTotpDigits)
        assertEquals(30L, parsed.offlineTotpStepSecs)
    }

    @Test
    fun rejectsCleartextHttpMissingTokenInvalidSchemeAndMalformedSecurityFields() {
        // Cleartext primary URL
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse("tetherguard://pair?server=http%3A%2F%2F192.168.1.50%3A8443&token=abc")
        }

        // Cleartext LAN URL
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse(
                "tetherguard://pair?server=https%3A%2F%2Fguard.example.com&lan=http%3A%2F%2F192.168.1.50%3A8443&token=abc"
            )
        }

        // Missing token
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse("tetherguard://pair?server=https%3A%2F%2Fguard.example.com")
        }

        // Unsupported scheme
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse("https://guard.example.com/pair?token=abc")
        }

        // Unsupported action host
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse("tetherguard://other?server=https%3A%2F%2Fguard.example.com&token=abc")
        }

        // Invalid CA SHA-256 fingerprint
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse(
                "tetherguard://pair?server=https%3A%2F%2Fguard.example.com&token=abc&ca_sha256=not-a-sha256"
            )
        }

        // Invalid otpauth URI
        assertThrows(PairingPayloadException::class.java) {
            PairingPayloadParser.parse(
                "tetherguard://pair?server=https%3A%2F%2Fguard.example.com&token=abc&totp_uri=otpauth://hotp/Test?secret=INVALID"
            )
        }
    }

    @Test
    fun zxingDecoderRoundTripsStandardAndInvertedQrLuminance() {
        val uri = "tetherguard://pair?server=https%3A%2F%2Fguard.example.com&token=0123456789abcdef0123456789abcdef"
        val size = 256
        val matrix = QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, size, size)

        val standardLuminance = ByteArray(size * size)
        val invertedLuminance = ByteArray(size * size)
        for (y in 0 until size) {
            for (x in 0 until size) {
                val dark = matrix.get(x, y)
                standardLuminance[y * size + x] = if (dark) 0x00.toByte() else 0xFF.toByte()
                invertedLuminance[y * size + x] = if (dark) 0xFF.toByte() else 0x00.toByte()
            }
        }

        assertEquals(uri, QrCodeDecoder.decodeLuminance(standardLuminance, size, size))
        assertEquals(uri, QrCodeDecoder.decodeLuminance(invertedLuminance, size, size))
    }
}
