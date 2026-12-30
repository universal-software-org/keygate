package org.universalsoftware.keygate

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.device.Level
import org.universalsoftware.keygate.device.QrDecode
import org.universalsoftware.keygate.model.*
import org.universalsoftware.keygate.net.readFrame

class PlainTest {
    @Test
    fun timesAreWords() {
        val words = listOf(0, 900, 3600, 14400, 28800, 72000).map(Texts::duration)
        assertEquals(listOf("Once", "15 min", "1 hour", "4 hours", "8 hours", "20 hours"), words)
    }

    @Test
    fun onlySecureHardwareLevelsAreSecure() {
        // KeyProperties: unknown -1, software 0, trusted environment 1, StrongBox 2, unknown but secure -2.
        assertEquals(listOf(true, false, false, true, true), listOf(-2, -1, 0, 1, 2).map(Level::secure))
    }

    @Test
    fun aKeyOutsideSecureHardwareIsRefusedExceptInADebugBuildWhichSaysSo() {
        assertNull(Level.judge(level = 1, enforced = true, debug = false))
        assertNull(Level.judge(level = 2, enforced = true, debug = true))
        // A software key, and secure hardware that leaves the fingerprint to Android.
        for ((level, enforced) in listOf(0 to true, 0 to false, 1 to false)) {
            assertThrows(KeysRefused::class.java) { Level.judge(level, enforced, debug = false) }
            assertTrue(Level.judge(level, enforced, debug = true)!!.startsWith("DEBUG BUILD"))
        }
    }

    @Test
    fun theStateRustMakesIsRead() {
        val state = Snapshot.parse(javaClass.getResource("/state.json")!!.readText())
        assertEquals(500, state.unlockedSeconds)
        assertEquals(1, state.missing)
        val (good, unknown, bad) = state.requests
        assertEquals(11L, good.handle)
        assertEquals("server0", good.server)
        assertEquals("key 0", good.key)
        assertEquals(listOf(0, 900, 3600, 14400, 28800, 72000), good.choices)
        assertEquals(3600, good.window)
        assertTrue(good.shared)
        assertFalse(unknown.shared)
        assertEquals(16, good.id.size)
        assertNull(good.invalid)
        assertNull(unknown.server)
        assertNull(unknown.window)
        assertTrue(unknown.fingerprint!!.startsWith("SHA256:"))
        assertNotNull(bad.invalid)
        assertEquals(60, bad.secondsLeft)
        assertEquals(Refusal("key 1", true, 12), state.refused)
        assertTrue(state.changes.isEmpty())
        assertEquals(90, state.unlockAsked)
    }

    @Test
    fun aQrCodeInACameraFrameIsRead() {
        val text = "keygate-pair-1|100.64.0.1:7390|-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s|AQEB"
        val code = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 400, 400)
        // A frame of 640 by 480 whose rows are padded to 704 bytes, with the code off centre.
        val frame = ByteArray(704 * 480) { 0xC8.toByte() }
        for (y in 0 until 400) for (x in 0 until 400) {
            frame[(y + 40) * 704 + x + 100] = if (code[x, y]) 0x10 else 0xF0.toByte()
        }
        assertEquals(text, QrDecode.decode(frame, 704, 640, 480))
        assertNull(QrDecode.decode(ByteArray(704 * 480), 704, 640, 480))
        assertNull("a short buffer", QrDecode.decode(ByteArray(10), 704, 640, 480))
    }
}

/** As Android's TLS stream: a read of no bytes waits for the next ones, which never come. */
class FrameTest {
    private fun android(bytes: ByteArray) = object : java.io.InputStream() {
        private val inner = java.io.ByteArrayInputStream(bytes)
        override fun read() = inner.read()
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            check(len > 0) { "this read would never return" }
            // And no more than what one TLS record held.
            return inner.read(b, off, minOf(len, 3))
        }
    }

    private fun framed(length: Int, payload: ByteArray) =
        java.nio.ByteBuffer.allocate(4 + payload.size).putInt(length).put(payload).array()

    @Test
    fun aFrameIsReadWithoutAskingForNothing() {
        val payload = "0123456789".toByteArray()
        assertArrayEquals(payload, readFrame(android(framed(10, payload))))
        assertArrayEquals(ByteArray(0), readFrame(android(framed(0, ByteArray(0)))))
    }

    @Test
    fun aFrameThatIsCutOffOrTooLargeOrNegativeIsAnError() {
        // The one that is too large is all there: nothing but its size is wrong with it.
        val huge = 2 * 1024 * 1024 + 1
        for (bytes in listOf(framed(10, byteArrayOf(1)), framed(huge, ByteArray(huge)), framed(-1, ByteArray(0)))) {
            assertThrows(java.io.IOException::class.java) { readFrame(android(bytes)) }
        }
    }
}
