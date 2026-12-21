package net.xvv.dingo.components

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader
import java.nio.ByteBuffer

/** One offline reader per scanner, used only on its serial worker. QR finder patterns handle rotation. */
internal class QRDecoder {
    private val reader = QRCodeMultiReader()
    private var luma = ByteArray(0)

    /** YUV_420_888's Y plane has one byte per pixel. Row padding can be absent on the final row. */
    fun frame(buffer: ByteBuffer, width: Int, height: Int, rowStride: Int): List<String> {
        val plane = buffer.duplicate()
        val start = plane.position()
        if (luma.size < width * height) luma = ByteArray(width * height)
        if (rowStride == width) {
            plane.get(luma, 0, width * height)
        } else {
            for (row in 0 until height) {
                plane.position(start + row * rowStride)
                plane.get(luma, row * width, width)
            }
        }
        return read(PlanarYUVLuminanceSource(luma, width, height, 0, 0, width, height, false))
    }

    fun photo(pixels: IntArray, width: Int, height: Int): List<String> {
        // QR images exported as transparent PNGs rely on a white background. ZXing ignores alpha.
        for (index in pixels.indices) {
            if (pixels[index] ushr 24 == 0) pixels[index] = -1
        }
        val source = RGBLuminanceSource(width, height, pixels)
        val hints = mapOf(DecodeHintType.TRY_HARDER to true)
        return read(source, hints).ifEmpty { read(source.invert(), hints) }
    }

    private fun read(source: LuminanceSource, hints: Map<DecodeHintType, Boolean>? = null): List<String> =
        try {
            reader.decodeMultiple(BinaryBitmap(HybridBinarizer(source)), hints).map { it.text }
        } catch (_: NotFoundException) {
            emptyList()
        }
}
