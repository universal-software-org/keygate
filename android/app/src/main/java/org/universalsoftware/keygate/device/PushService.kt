package org.universalsoftware.keygate.device

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import org.universalsoftware.keygate.App

/** FCM's way in. The callbacks come on a background thread of the service, which may block for some seconds. */
// The token callbacks are deprecated for the installation id, which the bridge cannot send to yet (DevicePush).
@Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
class PushService : FirebaseMessagingService() {
    // The message's data is not looked at; only how urgent the sender made it.
    override fun onMessageReceived(message: RemoteMessage) =
        (application as App).pushed(message.originalPriority == RemoteMessage.PRIORITY_NORMAL)

    override fun onNewToken(token: String) = (application as App).push.send(token)
}
