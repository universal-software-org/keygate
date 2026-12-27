package org.universalsoftware.keygate

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Base64
import org.universalsoftware.keygate.ui.MainActivity

/**
 * Debug builds only: hands the model the text of a QR code, as the camera would, on the scan screen.
 * `adb shell am start -n org.universalsoftware.keygate.debug/org.universalsoftware.keygate.DebugActivity --es qr64 …`
 */
class DebugActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val qr = intent.getStringExtra("qr64")?.let { String(Base64.decode(it, Base64.DEFAULT)) }
        startActivity(Intent(this, MainActivity::class.java))
        if (qr != null) {
            val model = (application as App).model
            model.startScan()
            model.scanned(qr)
        }
        finish()
    }
}
