package org.universalsoftware.keygate.device

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader

/** The QR code in one camera frame's brightness plane, `null` if there is none. ZXing, on the phone, no services. */
object QrDecode {
    private val hints = mapOf(DecodeHintType.TRY_HARDER to true)

    /** `luma`: `height` rows of `stride` bytes, of which the first `width` are the picture. */
    fun decode(luma: ByteArray, stride: Int, width: Int, height: Int): String? {
        if (stride < width || luma.size < stride.toLong() * (height - 1) + width) return null
        val source = PlanarYUVLuminanceSource(luma, stride, height, 0, 0, width, height, false)
        val straight = BinaryBitmap(HybridBinarizer(source))
        return read(straight) ?: read(BinaryBitmap(HybridBinarizer(source.invert())))
    }

    private fun read(bitmap: BinaryBitmap): String? = try {
        QRCodeReader().decode(bitmap, hints).text
    } catch (e: ReaderException) {
        null
    }
}
