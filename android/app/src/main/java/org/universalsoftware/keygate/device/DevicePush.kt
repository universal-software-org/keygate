package org.universalsoftware.keygate.device

import android.app.NotificationManager
import android.content.Context
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.installations.FirebaseInstallations
import com.google.firebase.messaging.FirebaseMessaging
import org.universalsoftware.keygate.BuildConfig
import org.universalsoftware.keygate.model.Pc
import org.universalsoftware.keygate.model.Push
import org.universalsoftware.keygate.model.Store
import java.util.concurrent.Executor

/**
 * Firebase, only to get a token and to be woken. Its automatic start and data collection are off (the manifest), so it
 * does nothing until a phone is paired. The token API is the one that keygate's bridge can send to; its successor, the
 * installation id, must stay off until the bridge speaks it.
 */
@Suppress("DEPRECATION")
class DevicePush(
    private val context: Context,
    private val store: Store,
    private val pc: Pc,
    private val io: Executor,
) : Push {
    @Volatile private var state = State.WAITING

    private enum class State { WAITING, NO_TOKEN, NOT_SENT, SENT }

    private val configured: Boolean = BuildConfig.FCM_APP_ID.isNotEmpty()

    /** Only for a paired phone: nothing of Google's runs before. */
    fun start() {
        if (!configured || FirebaseApp.getApps(context).isNotEmpty()) return
        FirebaseApp.initializeApp(
            context,
            FirebaseOptions.Builder()
                .setApplicationId(BuildConfig.FCM_APP_ID)
                .setApiKey(BuildConfig.FCM_API_KEY)
                .setProjectId(BuildConfig.FCM_PROJECT_ID)
                .setGcmSenderId(BuildConfig.FCM_SENDER_ID)
                .build(),
        )
    }

    override fun status(): String {
        if (!configured) return "Notifications: not set up in this build."
        if (!context.getSystemService(NotificationManager::class.java).areNotificationsEnabled()) {
            return "Notifications: off. Allow them in Android settings."
        }
        return when (state) {
            State.WAITING -> "Notifications: setting up…"
            State.NO_TOKEN -> "Notifications: not working, Google gave no token."
            State.NOT_SENT -> "Notifications: the PC does not have this phone's address yet."
            State.SENT -> "Notifications: on."
        }
    }

    override fun register() {
        if (!configured || store.pairing == null || state == State.SENT) return
        start()
        FirebaseMessaging.getInstance().token.addOnCompleteListener(io) { task ->
            if (task.isSuccessful) send(task.result) else state = State.NO_TOKEN
        }
    }

    /** On a background thread. */
    fun send(token: String) {
        val pairing = store.pairing ?: return
        val sent = try {
            pc.sendToken(pairing, token)
            State.SENT
        } catch (e: Exception) {
            State.NOT_SENT
        }
        // The pairing may have been removed meanwhile, and the next one needs its own.
        if (store.pairing?.id.contentEquals(pairing.id)) state = sent
    }

    override fun forget() {
        state = State.WAITING
        if (!configured || FirebaseApp.getApps(context).isEmpty()) return
        FirebaseMessaging.getInstance().deleteToken().addOnCompleteListener(io) {
            FirebaseInstallations.getInstance().delete()
        }
    }
}
