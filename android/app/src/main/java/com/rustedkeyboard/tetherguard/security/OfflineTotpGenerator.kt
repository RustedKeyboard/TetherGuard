package com.rustedkeyboard.tetherguard.security

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-JVM RFC 6238 HMAC-SHA1 TOTP generator matching `crates/guard-policy/src/totp.rs`
 * bit-for-bit (RFC 4648 Base32 secret decoding, 8-byte big-endian step counter, dynamic
 * truncation, zero-padded 6–8 digit output).
 *
 * Security invariant: never logs secrets or generated codes, and wipes decoded key bytes in
 * `finally` immediately after HMAC computation.
 */
object OfflineTotpGenerator {
    private const val HMAC_SHA1_ALGO = "HmacSHA1"
    private const val MIN_SECRET_BYTES = 10

    private val POW10 = intArrayOf(
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
    )

    fun decodeBase32(secretBase32: String): ByteArray {
        val cleaned = buildString(secretBase32.length) {
            for (ch in secretBase32) {
                if (!ch.isWhitespace() && ch != '-' && ch != '=') {
                    append(ch.uppercaseChar())
                }
            }
        }
        if (cleaned.isEmpty()) {
            throw IllegalArgumentException("Base32 TOTP secret is empty")
        }

        val out = ByteArray((cleaned.length * 5) / 8)
        var buffer = 0
        var bitsLeft = 0
        var outIdx = 0

        for (ch in cleaned) {
            val value = when (ch) {
                in 'A'..'Z' -> ch - 'A'
                in '2'..'7' -> (ch - '2') + 26
                else -> throw IllegalArgumentException("Invalid Base32 character in TOTP secret")
            }
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                out[outIdx++] = ((buffer shr bitsLeft) and 0xFF).toByte()
            }
        }

        val decoded = if (outIdx == out.size) out else out.copyOf(outIdx)
        if (decoded.size < MIN_SECRET_BYTES) {
            decoded.fill(0)
            throw IllegalArgumentException(
                "TOTP secret too short (${decoded.size} bytes; minimum $MIN_SECRET_BYTES bytes)"
            )
        }
        return decoded
    }

    fun generateAt(
        secretBase32: String,
        unixEpochSecs: Long,
        digits: Int = 6,
        stepSecs: Long = 30L,
    ): String {
        require(digits in 6..8) { "TOTP digits must be between 6 and 8, got $digits" }
        require(stepSecs > 0L) { "TOTP stepSecs must be > 0" }
        require(unixEpochSecs >= 0L) { "unixEpochSecs must be >= 0" }

        val keyBytes = decodeBase32(secretBase32)
        try {
            val counter = unixEpochSecs / stepSecs
            val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()

            val mac = Mac.getInstance(HMAC_SHA1_ALGO)
            mac.init(SecretKeySpec(keyBytes, HMAC_SHA1_ALGO))
            val hmac = mac.doFinal(counterBytes)

            val offset = hmac[hmac.size - 1].toInt() and 0x0F
            val binary = ((hmac[offset].toInt() and 0x7F) shl 24) or
                ((hmac[offset + 1].toInt() and 0xFF) shl 16) or
                ((hmac[offset + 2].toInt() and 0xFF) shl 8) or
                (hmac[offset + 3].toInt() and 0xFF)

            val otp = binary % POW10[digits]
            return otp.toString().padStart(digits, '0')
        } finally {
            keyBytes.fill(0)
        }
    }

    fun formatCodeForDisplay(code: String): String {
        val mid = code.length / 2
        return if (code.length >= 6) {
            "${code.substring(0, mid)} ${code.substring(mid)}"
        } else {
            code
        }
    }

    fun remainingSecondsInStep(
        unixEpochSecs: Long,
        stepSecs: Long = 30L,
    ): Long {
        require(stepSecs > 0L) { "TOTP stepSecs must be > 0" }
        val elapsed = Math.floorMod(unixEpochSecs, stepSecs)
        return stepSecs - elapsed
    }

    fun stepProgress(
        unixEpochMillis: Long,
        stepSecs: Long = 30L,
    ): Float {
        require(stepSecs > 0L) { "TOTP stepSecs must be > 0" }
        val stepMillis = stepSecs * 1_000L
        val elapsedMillis = Math.floorMod(unixEpochMillis, stepMillis)
        val remainingMillis = stepMillis - elapsedMillis
        return (remainingMillis.toFloat() / stepMillis.toFloat()).coerceIn(0f, 1f)
    }
}
