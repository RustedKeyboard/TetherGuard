package com.rustedkeyboard.tetherguard.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class OfflineTotpGeneratorTest {

    // RFC 6238 Appendix B secret: ASCII "12345678901234567890" encoded in RFC 4648 Base32.
    private val rfc6238SecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @Test
    fun matchesAllOfficialRfc6238AppendixBSha1Vectors() {
        val vectors = listOf(
            59L to ("287082" to "94287082"),
            1_111_111_109L to ("081804" to "07081804"),
            1_111_111_111L to ("050471" to "14050471"),
            1_234_567_890L to ("005924" to "89005924"),
            2_000_000_000L to ("279037" to "69279037"),
            20_000_000_000L to ("353130" to "65353130"),
        )

        for ((epochSecs, expectedPair) in vectors) {
            val (expected6, expected8) = expectedPair
            val actual6 = OfflineTotpGenerator.generateAt(
                secretBase32 = rfc6238SecretBase32,
                unixEpochSecs = epochSecs,
                digits = 6,
                stepSecs = 30L,
            )
            val actual8 = OfflineTotpGenerator.generateAt(
                secretBase32 = rfc6238SecretBase32,
                unixEpochSecs = epochSecs,
                digits = 8,
                stepSecs = 30L,
            )
            assertEquals("6-digit mismatch at t=$epochSecs", expected6, actual6)
            assertEquals("8-digit mismatch at t=$epochSecs", expected8, actual8)
        }
    }

    @Test
    fun normalizesBase32RejectsInvalidSecretsAndFormatsDisplay() {
        val formattedSecret = "gezd-gnbv gy3t-qojq\ngezd gnbv gy3t qojq===="
        val code = OfflineTotpGenerator.generateAt(
            secretBase32 = formattedSecret,
            unixEpochSecs = 1_234_567_890L,
            digits = 6,
            stepSecs = 30L,
        )
        assertEquals("005924", code)
        assertEquals("005 924", OfflineTotpGenerator.formatCodeForDisplay(code))
        assertEquals("8900 5924", OfflineTotpGenerator.formatCodeForDisplay("89005924"))

        // Invalid Base32 alphabet
        assertThrows(IllegalArgumentException::class.java) {
            OfflineTotpGenerator.decodeBase32("INVALID!0189SECRET")
        }

        // Too short (< 10 decoded bytes, matching guard-policy totp.rs)
        assertThrows(IllegalArgumentException::class.java) {
            OfflineTotpGenerator.decodeBase32("JBSWY3DP")
        }

        // Invalid digits range
        assertThrows(IllegalArgumentException::class.java) {
            OfflineTotpGenerator.generateAt(rfc6238SecretBase32, 59L, digits = 4)
        }
    }

    @Test
    fun computesCountdownAndProgressBoundariesAccurately() {
        assertEquals(30L, OfflineTotpGenerator.remainingSecondsInStep(0L, 30L))
        assertEquals(29L, OfflineTotpGenerator.remainingSecondsInStep(1L, 30L))
        assertEquals(1L, OfflineTotpGenerator.remainingSecondsInStep(29L, 30L))
        assertEquals(30L, OfflineTotpGenerator.remainingSecondsInStep(30L, 30L))

        assertEquals(1.0f, OfflineTotpGenerator.stepProgress(0L, 30L), 0.001f)
        assertEquals(0.5f, OfflineTotpGenerator.stepProgress(15_000L, 30L), 0.001f)
        assertEquals(1f / 30f, OfflineTotpGenerator.stepProgress(29_000L, 30L), 0.001f)
    }
}
