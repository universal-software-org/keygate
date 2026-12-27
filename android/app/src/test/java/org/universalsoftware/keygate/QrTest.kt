package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.device.QrDecode
import java.util.zip.GZIPInputStream

/** The decoder on pictures, made from screenshots of keygate's pairing window: the emulator's camera cannot show one. */
class QrTest {
    private class Picture(val luma: ByteArray, val width: Int, val height: Int)

    /** A gzipped binary PGM. */
    private fun picture(name: String): Picture {
        val bytes = GZIPInputStream(javaClass.getResourceAsStream("/qr/$name.pgm.gz")!!).use { it.readBytes() }
        val header = String(bytes, 0, 32, Charsets.ISO_8859_1).split('\n')
        val (width, height) = header[1].split(' ').map(String::toInt)
        return Picture(bytes.copyOfRange(bytes.size - width * height, bytes.size), width, height)
    }

    private fun read(name: String) = picture(name).let { QrDecode.decode(it.luma, it.width, it.width, it.height) }

    @Test
    fun theCodeOnThePcsScreenIsReadHoweverItIsHeldAndLit() {
        val straight = read("screen")!!
        assertTrue(straight, straight.startsWith("keygate-pair-1|"))
        for (name in listOf("rotated", "blurred", "uneven", "all", "inverted")) {
            assertEquals(name, straight, read(name))
        }
        val light = read("screen-light")!!
        assertTrue(light, light.startsWith("keygate-pair-1|"))
        println("addresses: ${straight.split('|')[1]} and ${light.split('|')[1]}")
    }

    @Test
    fun rowsLongerThanThePictureAreSkippedOver() {
        val plain = picture("screen")
        val stride = plain.width + 64
        val padded = ByteArray(stride * plain.height) { 90 }
        for (row in 0 until plain.height) plain.luma.copyInto(padded, row * stride, row * plain.width, (row + 1) * plain.width)
        assertEquals(read("screen"), QrDecode.decode(padded, stride, plain.width, plain.height))
    }

    @Test
    fun aPictureThatIsSmallerThanItSaysAndOneWithoutACodeGiveNothing() {
        assertNull(QrDecode.decode(ByteArray(100), 640, 640, 480))
        assertNull(QrDecode.decode(ByteArray(640 * 480), 320, 640, 480))
        assertNull(QrDecode.decode(ByteArray(640 * 480) { (it % 251).toByte() }, 640, 640, 480))
    }
}
