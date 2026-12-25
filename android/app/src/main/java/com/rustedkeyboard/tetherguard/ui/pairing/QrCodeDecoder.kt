package com.rustedkeyboard.tetherguard.ui.pairing

import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure-JVM ZXing QR decoder usable both from CameraX [ImageAnalysis] frames and JVM unit tests.
 */
object QrCodeDecoder {
    private val DECODE_HINTS: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.CHARACTER_SET to "UTF-8",
    )

    fun decodeLuminance(
        luminance: ByteArray,
        width: Int,
        height: Int,
    ): String? {
        if (width <= 0 || height <= 0 || luminance.size < width * height) {
            return null
        }
        val source = PlanarYUVLuminanceSource(
            luminance,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        val reader = MultiFormatReader().apply { setHints(DECODE_HINTS) }

        val normal = tryDecode(reader, BinaryBitmap(HybridBinarizer(source)))
        if (normal != null) return normal

        // Fallback for inverted (white-on-dark) QR codes rendered on dark-mode displays.
        return tryDecode(reader, BinaryBitmap(HybridBinarizer(source.invert())))
    }

    private fun tryDecode(reader: MultiFormatReader, bitmap: BinaryBitmap): String? {
        return try {
            reader.decodeWithState(bitmap).text
        } catch (_: NotFoundException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            reader.reset()
        }
    }
}

/**
 * CameraX [ImageAnalysis.Analyzer] that extracts the Y luminance plane (handling padded row
 * strides) and emits decoded QR text once per scan cycle.
 */
class QrCameraAnalyzer(
    private val isPaused: () -> Boolean,
    private val onQrDecoded: (String) -> Unit,
) : ImageAnalysis.Analyzer {
    private val emitted = AtomicBoolean(false)

    fun reset() {
        emitted.set(false)
    }

    override fun analyze(image: ImageProxy) {
        try {
            if (isPaused() || emitted.get()) return
            val yPlane = image.planes.firstOrNull() ?: return
            val width = image.width
            val height = image.height
            val rowStride = yPlane.rowStride
            val pixelStride = yPlane.pixelStride
            val buffer = yPlane.buffer
            val data = extractPackedLuminance(buffer, width, height, rowStride, pixelStride)
            val decoded = QrCodeDecoder.decodeLuminance(data, width, height)
            if (!decoded.isNullOrBlank() && emitted.compareAndSet(false, true)) {
                onQrDecoded(decoded)
            }
        } finally {
            image.close()
        }
    }

    private fun extractPackedLuminance(
        buffer: java.nio.ByteBuffer,
        width: Int,
        height: Int,
        rowStride: Int,
        pixelStride: Int,
    ): ByteArray {
        buffer.rewind()
        val out = ByteArray(width * height)
        if (pixelStride == 1 && rowStride == width && buffer.remaining() >= out.size) {
            buffer.get(out)
            return out
        }
        val rowBuffer = ByteArray(rowStride)
        var outOffset = 0
        for (row in 0 until height) {
            val toRead = minOf(rowStride, buffer.remaining())
            if (toRead <= 0) break
            buffer.get(rowBuffer, 0, toRead)
            if (pixelStride == 1) {
                val copyLen = minOf(width, toRead)
                System.arraycopy(rowBuffer, 0, out, outOffset, copyLen)
            } else {
                var col = 0
                var srcIdx = 0
                while (col < width && srcIdx < toRead) {
                    out[outOffset + col] = rowBuffer[srcIdx]
                    col++
                    srcIdx += pixelStride
                }
            }
            outOffset += width
        }
        return out
    }
}
