package org.universalsoftware.keygate.ui

import android.Manifest
import android.app.Activity
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.WindowInsets
import android.view.WindowManager
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import org.universalsoftware.keygate.App
import org.universalsoftware.keygate.BuildConfig
import org.universalsoftware.keygate.device.BiometricFinger
import org.universalsoftware.keygate.device.Scanner
import org.universalsoftware.keygate.model.Model
import org.universalsoftware.keygate.model.Request
import org.universalsoftware.keygate.model.Screen

/** The only screen of the app; what is on it follows the model. */
class MainActivity : Activity(), Actions {
    private val app get() = application as App
    private val model: Model get() = app.model
    private val finger by lazy { BiometricFinger(this, app.keys) }
    private val ticker = Handler(Looper.getMainLooper())
    private var scanner: Scanner? = null
    private var shown: Screen? = null
    /** The views that show a time left, changed alone when only a second has passed. */
    private val ticking = mutableListOf<TextView>()
    private var page: Page? = null
    private var back: OnBackInvokedCallback? = null

    private val tick = object : Runnable {
        override fun run() {
            model.tick()
            ticker.postDelayed(this, TICK_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Every screen names servers or shows a code: no screenshots, no recents picture, nothing drawn over it.
        if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        if (savedInstanceState == null) takeTap(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeTap(intent)
        model.refresh()
    }

    private fun takeTap(intent: Intent) {
        if (intent.getBooleanExtra(OPEN, false)) model.openWaiting()
    }

    override fun onStart() {
        super.onStart()
        app.inFront = true
        model.changed = ::render
        shown = null
        render()
        model.resumed()
        ticker.post(tick)
    }

    override fun onStop() {
        app.inFront = false
        model.changed = {}
        ticker.removeCallbacks(tick)
        stopScanner()
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) model.shown()
    }

    private fun stopScanner() {
        scanner?.stop()
        scanner = null
    }

    /** Turned or resized: everything is somewhere else. */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val screen = shown
        shown = null
        render(keep = page?.text?.scrollY.takeIf { screen != null } ?: 0)
    }

    private fun render() = render(keep = null)

    /** `keep`: how far the text was scrolled; `null`: kept only for the same request. */
    private fun render(keep: Int?) {
        val screen = model.screen
        if (onlySecondPassed(screen)) return
        val before = shown
        val scrolled = keep ?: page?.text?.scrollY?.takeIf { sameText(before, screen) } ?: 0
        shown = screen
        ticking.clear()
        stopScanner()
        val body = Column(this)
        val foot = Column(this)
        val showAbout = screen is Screen.Welcome || screen is Screen.Home
        val approval = screen as? Screen.Approval
        val hostBadge = approval?.takeIf { it.ended == null }?.let {
            val known = it.warning == null
            (if (known) "Known host" else "Unknown host") to known
        }
        val (bar, time) = bar(
            this,
            approval?.let(Screens::countdownText),
            if (showAbout) ::openAbout else null,
            if (screen is Screen.Home) "Settings" else "About",
            hostBadge = hostBadge,
        )
        when (screen) {
            is Screen.Welcome -> Screens.welcome(body, foot, screen, allowWarm, { allowWarm = it }, this)
            is Screen.Scan -> {
                Screens.scan(body, foot, screen, this)
                preview(body)
            }
            is Screen.Compare -> Screens.compare(body, foot, screen, this)
            is Screen.Home -> Screens.home(body, foot, screen, !notificationsAllowed(), ticking, this)
            is Screen.Approval -> {
                ticking += time
                Screens.approval(body, foot, screen, this)
            }
            is Screen.Remove -> Screens.remove(body, foot, screen, this)
            is Screen.About -> Screens.about(
                body,
                foot,
                BuildConfig.VERSION_NAME,
                paired = model.isPaired,
                notifications = app.push.status(),
                act = this,
            )
        }
        val next = Page(this, bar, body, foot, model::shown, {})
        next.setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsets.CONSUMED
        }
        page = next
        setContentView(next)
        if (scrolled > 0) next.text.post { next.text.scrollTo(0, scrolled) }
        // What has just been drawn does not count at once.
        model.shown()
        followBack()
    }

    private fun sameText(before: Screen?, now: Screen): Boolean = when (now) {
        is Screen.Approval -> before is Screen.Approval && before.request.id.contentEquals(now.request.id) &&
            before.ended == now.ended
        is Screen.Home -> before is Screen.Home
        else -> false
    }

    /** Rebuilding the screen each second would take a button from under the finger and TalkBack's place with it. */
    private fun onlySecondPassed(screen: Screen): Boolean {
        val before = shown
        when {
            screen is Screen.Approval && before is Screen.Approval -> {
                if (before.copy(secondsLeft = screen.secondsLeft) != screen) return false
                val text = Screens.countdownText(screen)
                ticking.firstOrNull()?.apply {
                    this.text = text
                    visibility = if (text.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE
                }
            }
            screen is Screen.Home && before is Screen.Home -> {
                // The requests carry the seconds of the last answer, so a new answer draws the screen again.
                if (before.copy(left = screen.left) != screen) return false
                ticking.forEachIndexed { index, view -> view.text = Screens.cardDetail(screen, index) }
            }
            else -> return false
        }
        shown = screen
        return true
    }

    private fun preview(body: Column) {
        val camera = Scanner(this, model::scanned) {
            body.status("The camera did not start.")
        }
        scanner = camera
        // 16:9 as the camera's frames, and all of it on the screen.
        val screen = resources.displayMetrics
        val sideways = screen.widthPixels > screen.heightPixels
        val height = screen.heightPixels * (if (sideways) 45 else 50) / 100
        val width = if (sideways) height * 16 / 9 else height * 9 / 16
        val view = camera.preview()
        view.contentDescription = "Camera"
        body.addView(view, LinearLayout.LayoutParams(width, height).apply {
            topMargin = body.dp(16)
            gravity = Gravity.CENTER_HORIZONTAL
        })
    }

    /** Back goes a step back inside the app where there is one; otherwise Android leaves it. */
    private fun followBack() {
        back?.let(onBackInvokedDispatcher::unregisterOnBackInvokedCallback)
        back = null
        if (!model.canGoBack) return
        back = OnBackInvokedCallback { model.back() }.also {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, it)
        }
    }

    private fun notificationsAllowed() = getSystemService(NotificationManager::class.java).areNotificationsEnabled()

    private var allowWarm: Boolean = false

    override fun pair(allowWarm: Boolean) {
        this.allowWarm = allowWarm
        val needed = buildList {
            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                add(Manifest.permission.CAMERA)
            }
            if (Build.VERSION.SDK_INT >= 37 &&
                checkSelfPermission("android.permission.ACCESS_LOCAL_NETWORK") != PackageManager.PERMISSION_GRANTED
            ) {
                add("android.permission.ACCESS_LOCAL_NETWORK")
            }
        }
        if (needed.isEmpty()) model.startScan(allowWarm)
        else requestPermissions(needed.toTypedArray(), CAMERA)
    }

    override fun allowNotifications() {
        val asked = getPreferences(MODE_PRIVATE)
        // Android shows the question twice at most; after that only its settings can allow them.
        if (asked.getBoolean(ASKED, false) && !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
            val settings = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
            startActivity(settings.putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        } else {
            asked.edit().putBoolean(ASKED, true).apply()
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFY)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        val cameraGranted = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
        when {
            requestCode == CAMERA && cameraGranted -> model.startScan(allowWarm)
            requestCode == CAMERA -> model.cameraDenied()
            requestCode == NOTIFY -> {
                shown = null
                render()
                if (granted) app.push.register()
            }
        }
    }

    override fun cancel() = model.cancelPairing()
    override fun refresh() = model.refresh()
    override fun warmUnlock(hours: Int) = model.warmUnlock(hours, finger)
    override fun lockVault() = model.lockVault()
    override fun open(request: Request) = model.openRequest(request.id)
    override fun otherTimes() = model.otherTimes()
    override fun approve(choice: Int) = model.approve(choice, finger)
    override fun deny() = model.deny()
    override fun back() = model.back()
    override fun askRemove() = model.askRemove()
    override fun remove() = model.remove()
    override fun openAbout() = model.openAbout()
    override fun openUrl(url: String) {
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
    }

    companion object {
        const val OPEN = "open"
        private const val ASKED = "asked-notifications"
        private const val CAMERA = 1
        private const val NOTIFY = 2
        private const val TICK_MS = 250L
    }
}
