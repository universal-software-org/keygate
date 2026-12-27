package org.universalsoftware.keygate

import android.app.Application
import android.os.Build
import android.os.SystemClock
import android.text.format.DateFormat
import org.universalsoftware.keygate.device.DeviceKeys
import org.universalsoftware.keygate.device.DevicePush
import org.universalsoftware.keygate.device.DeviceStore
import org.universalsoftware.keygate.device.Notifications
import org.universalsoftware.keygate.model.Clock
import org.universalsoftware.keygate.model.Model
import org.universalsoftware.keygate.model.Notice
import org.universalsoftware.keygate.model.onPush
import org.universalsoftware.keygate.net.Link
import org.universalsoftware.keygate.net.Timeouts
import java.util.Date
import java.util.concurrent.Executors

class App : Application() {
    lateinit var keys: DeviceKeys
        private set
    lateinit var push: DevicePush
        private set
    lateinit var notifications: Notifications
        private set
    lateinit var model: Model
        private set

    /** Whether a screen of the app is in front. */
    @Volatile var inFront = false

    private val clock = object : Clock {
        override fun now() = SystemClock.elapsedRealtime()
        override fun timeOfDay(at: Long): String =
            DateFormat.getTimeFormat(this@App).format(Date(System.currentTimeMillis() + at - now()))
    }
    private val io = Executors.newCachedThreadPool()
    private val store by lazy { DeviceStore(this) }

    private fun link(timeouts: Timeouts) =
        Link(clock, { System.currentTimeMillis() / 1000 }, keys::connectionSign, timeouts)

    override fun onCreate() {
        super.onCreate()
        keys = DeviceKeys(this)
        notifications = Notifications(this)
        val pc = link(Timeouts())
        push = DevicePush(this, store, pc, io)
        if (paired()) push.start()
        val name = Build.MODEL.take(MAX_NAME)
        model = Model(pc, keys, store, clock, push, name, { io.execute(it) }, { mainExecutor.execute(it) })
        // A notice goes when nothing waits any more, and one that asked for the unlock changes.
        model.heard = { heard ->
            val notice = heard?.let { Notice.of(it) } ?: Notice.None
            if (notice.outdates(notifications.title())) notifications.show(notice, quiet = true)
        }
    }

    fun paired(): Boolean = store.pairing != null

    /**
     * A push arrived; called on a background thread, and does its work there: FCM allows a few seconds. `quiet`: it was
     * sent without urgency, as for something that has ended.
     */
    fun pushed(quiet: Boolean = false) {
        val notice = onPush(link(Timeouts(PUSH_CONNECT_MS, PUSH_TOTAL_MS)), store.pairing)
        if (inFront) mainExecutor.execute { model.refresh() }
        notifications.show(notice, quiet)
    }

    private companion object {
        const val MAX_NAME = 40
        const val PUSH_CONNECT_MS = 5000
        const val PUSH_TOTAL_MS = 8000
    }
}
