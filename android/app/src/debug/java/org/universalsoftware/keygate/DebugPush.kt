package org.universalsoftware.keygate

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread

/**
 * Debug builds only: does what an FCM message does, without Google.
 * `adb shell am broadcast -n org.universalsoftware.keygate.debug/org.universalsoftware.keygate.DebugPush`
 */
class DebugPush : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val done = goAsync()
        thread {
            (context.applicationContext as App).pushed()
            done.finish()
        }
    }
}
