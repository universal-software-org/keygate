package org.universalsoftware.keygate.device

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.universalsoftware.keygate.R
import org.universalsoftware.keygate.model.Notice
import org.universalsoftware.keygate.model.NoticeText
import org.universalsoftware.keygate.ui.MainActivity

/** One notification, which says what waits and only that on a locked screen. It has no button that approves. */
class Notifications(private val context: Context) {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Requests", NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            },
        )
    }

    /** The title of the notification that is up, if one is. */
    fun title(): String? =
        manager.activeNotifications.firstOrNull { it.id == ID }?.notification?.extras?.getString(Notification.EXTRA_TITLE)

    /** `quiet`: see [Notice.shownAfter]; it makes no sound either. */
    fun show(notice: Notice, quiet: Boolean = false) {
        if (!notice.shownAfter(quiet, title() != null)) return
        val locked = context.getSystemService(KeyguardManager::class.java).isKeyguardLocked
        val text = NoticeText.of(notice, locked) ?: return clear()
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).putExtra(MainActivity.OPEN, true),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val public = builder().setContentTitle(text.lockScreen).build()
        val notification = builder()
            .setContentTitle(text.title)
            .setContentText(text.detail)
            .setStyle(text.detail?.let { Notification.BigTextStyle().bigText(it) })
            .setContentIntent(open)
            .setAutoCancel(true)
            .setOnlyAlertOnce(quiet)
            .setTimeoutAfter(text.timeoutMs)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public)
            .build()
        manager.notify(ID, notification)
    }

    fun clear() = manager.cancel(ID)

    private fun builder() = Notification.Builder(context, CHANNEL)
        // A server's name is no link to open.
        .setAllowSystemGeneratedContextualActions(false)
        .setSmallIcon(R.drawable.ic_notification)
        .setCategory(Notification.CATEGORY_MESSAGE)

    private companion object {
        const val CHANNEL = "requests"
        const val ID = 1
    }
}
