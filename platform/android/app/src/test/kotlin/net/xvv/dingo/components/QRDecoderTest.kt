package net.xvv.dingo.components

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class QRDecoderTest {
    private val reader = QRDecoder()
    private val link = "dingo://setup?url=https%3A%2F%2Fvpn.example.net&key=" +
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8%3D"
    private val side = 360

    @Test
    fun cameraReadsARotatedCodeWithPaddedRowsAndNoTrailingPadding() {
        val code = QRCodeWriter().encode(link, BarcodeFormat.QR_CODE, side, side)
        val stride = side + 32
        val start = 8
        val plane = ByteBuffer.allocateDirect(start + (side - 1) * stride + side)
        for (y in 0 until side) {
            for (x in 0 until side) {
                val luminance = if (code[y, side - 1 - x]) 0 else 255
                plane.put(start + y * stride + x, luminance.toByte())
            }
        }
        plane.position(start)
        assertEquals(listOf(link), reader.frame(plane, side, side, stride))
        assertEquals(start, plane.position())
        // Reusing the reader on a smaller, blank frame cannot replay the previous code.
        assertTrue(reader.frame(ByteBuffer.allocate(100 * 100), 100, 100, 100).isEmpty())
    }

    @Test
    fun photosReadOrdinaryInvertedAndTransparentCodesAndIgnoreBlankImages() {
        val pixels = photo(link)
        assertEquals(listOf(link), reader.photo(pixels, side, side))
        val inverted = IntArray(pixels.size) { pixels[it] xor 0x00ffffff }
        assertEquals(listOf(link), reader.photo(inverted, side, side))
        val transparent = IntArray(pixels.size) { if (pixels[it] == -1) 0 else pixels[it] }
        assertEquals(listOf(link), reader.photo(transparent, side, side))
        assertTrue(reader.photo(IntArray(side * side), side, side).isEmpty())
    }

    @Test
    fun onlyASetupCodeIsAcceptedEvenWithAnotherCodeInThePhoto() {
        val unrelated = photo("https://example.net")
        val setup = photo(link)
        val width = side * 2
        val pixels = IntArray(width * side)
        for (y in 0 until side) {
            unrelated.copyInto(pixels, y * width, y * side, (y + 1) * side)
            setup.copyInto(pixels, y * width + side, y * side, (y + 1) * side)
        }
        val payloads = reader.photo(pixels, width, side)
        assertTrue(payloads.contains("https://example.net"))
        assertEquals(listOf(link), payloads.mapNotNull(QRScanner::normalizedSetupLink))
    }

    @Test
    fun normalizationMatchesTheSetupLinkEnvelopeAndLeavesFieldValidationToReadLink() {
        val alternate = link.replace("dingo://setup?", "DINGO://SETUP/?")
        assertEquals(alternate, QRScanner.normalizedSetupLink(" \n$alternate\t"))
        assertEquals("dingo://setup?bad", QRScanner.normalizedSetupLink("dingo://setup?bad"))
        val limit = link.padEnd(4096, 'x')
        assertEquals(limit, QRScanner.normalizedSetupLink(limit))
        assertNull(QRScanner.normalizedSetupLink(limit + "x"))
        for (other in listOf("", "https://example.net", "dingo://setup.evil?", "dingo://setup/other?")) {
            assertNull(QRScanner.normalizedSetupLink(other))
        }
    }

    private fun photo(payload: String): IntArray {
        val code = QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, side, side)
        return IntArray(side * side) { if (code[it % side, it / side]) 0xff000000.toInt() else -1 }
    }
}
