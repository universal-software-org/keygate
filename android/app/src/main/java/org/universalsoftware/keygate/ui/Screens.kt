package org.universalsoftware.keygate.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Typeface
import android.util.TypedValue
import android.view.Gravity
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.TextView
import org.universalsoftware.keygate.R
import org.universalsoftware.keygate.model.Act
import org.universalsoftware.keygate.model.Press
import org.universalsoftware.keygate.model.Request
import org.universalsoftware.keygate.model.Screen
import org.universalsoftware.keygate.model.Texts
import org.universalsoftware.keygate.model.Tone

/** What the screens can ask for. */
interface Actions {
    fun pair(allowWarm: Boolean)
    fun cancel()
    fun refresh()
    fun warmUnlock(hours: Int)
    fun lockVault()
    fun open(request: Request)
    fun otherTimes()
    fun approve(choice: Int)
    fun deny()
    fun back()
    fun askRemove()
    fun remove()
    fun allowNotifications()
    fun openAbout()
    fun openUrl(url: String)
}

/** Each screen puts its text into `body`, which scrolls, and its buttons into `foot`, which stays at the bottom. */
object Screens {
    fun welcome(
        body: Column,
        foot: Column,
        screen: Screen.Welcome,
        allowWarmChecked: Boolean,
        onAllowWarmChanged: (Boolean) -> Unit,
        act: Actions,
    ) {
        body.statusPill("Universal Software", R.color.ac, R.color.acs, dot = false, top = 0)
        body.title("Approve SSH logins on your phone", 12)
        body.dim("See who wants to log in where, and decide with your fingerprint.", top = 6, sp = 15f)
        body.surfaceCard(top = 18) {
            kicker("How it works", top = 0)
            stepRow("01", "Scan QR", "Open Keygate on your PC and scan the pairing code.", top = 10)
            stepRow("02", "Verify 6-digit code", "Confirm the matching code on both screens.", top = 10)
            stepRow("03", "Private keys stay on PC", "Your phone only signs individual login approvals.", top = 10)
        }
        body.surfaceCard(top = 12) {
            kicker("Remote vault unlock", top = 0)
            val allowWarm = CheckBox(context).apply {
                text = "Allow unlocking PC vault from this phone"
                isChecked = allowWarmChecked
                setTextColor(context.getColor(R.color.ink))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                minHeight = dp(44)
                setOnCheckedChangeListener { _, checked -> onAllowWarmChanged(checked) }
            }
            place(allowWarm, top = 6)
            dim("Optional. You can revoke this anytime by unpairing.", top = 2, sp = 12f)
        }
        screen.message?.let { message -> body.box(R.color.soft, radius = 10, border = R.color.line) { status(message, 0) } }
        foot.button("Pair with your PC", Tone.MAIN) { act.pair(allowWarmChecked) }
    }

    private fun Column.stepRow(number: String, title: String, detail: String, top: Int) {
        val row = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
        }
        val num = TextView(context).apply {
            text = number
            setTextColor(context.getColor(R.color.ac))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.MONOSPACE
            fontFeatureSettings = "tnum"
        }
        val copy = Column(context).apply {
            text(title, 0, 14f, R.color.ink, weight = 600)
            dim(detail, 2, 13f)
        }
        row.addView(num, LinearLayout.LayoutParams(dp(26), LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            rightMargin = dp(8)
            topMargin = dp(2)
        })
        row.addView(copy, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        place(row, top)
    }

    fun scan(body: Column, foot: Column, screen: Screen.Scan, act: Actions) {
        body.title("Scan the code")
        body.dim("In Keygate on the PC press \"Pair a phone\" and point the camera at the code.", sp = 15f)
        screen.message?.let { message -> body.box(R.color.soft) { status(message, 0) } }
        foot.button("Cancel") { act.cancel() }
    }

    fun compare(body: Column, foot: Column, screen: Screen.Compare, act: Actions) {
        body.title("Compare the codes")
        val code = screen.code
        if (code == null) {
            body.status(screen.note ?: "Connecting to the PC…")
        } else {
            body.text(code, 18, 25f, weight = 600).contentDescription =
                "Code: " + code.replace("-", ", ").toList().joinToString(" ")
            body.status("Does the PC show the same code? Then confirm it on the PC. If not, cancel.", 18)
            body.dim("Waiting for the PC…")
            screen.note?.let { note -> body.box(R.color.soft) { status(note, 0) } }
        }
        foot.button("Cancel") { act.cancel() }
    }

    /** `ticking`: filled with the views that show a time left, in the order of the screen's cards. */
    fun home(
        body: Column,
        foot: Column,
        screen: Screen.Home,
        askNotifications: Boolean,
        ticking: MutableList<TextView>,
        act: Actions,
    ) {
        screen.problem?.let { problem ->
            val danger = screen.danger
            body.box(
                fill = if (danger) R.color.warnbg else R.color.soft,
                top = 0,
                radius = 10,
                border = if (danger) R.color.warn else R.color.line,
            ) {
                status(problem, 0, if (danger) R.color.warn else R.color.ink)
            }
        }
        body.title(screen.headline, if (screen.problem == null) 0 else 16)
        if (screen.unlock) {
            body.dim(if (screen.warmSeconds != null) Texts.UNLOCK_DETAIL_WARM else Texts.UNLOCK_DETAIL, top = 6, sp = 15f)
        } else {
            val fg = if (screen.vaultOpen) R.color.good else R.color.dim
            val bg = if (screen.vaultOpen) R.color.goodbg else R.color.soft
            body.statusPill(if (screen.vaultOpen) "Unlocked" else "Locked", fg, bg, dot = true, top = 8)
            body.dim(screen.vault, top = 6, sp = 14f)
        }
        if (!screen.keysGone && !screen.removed) {
            screen.cards.forEachIndexed { index, card ->
                body.tile(true, { act.open(screen.requests[index]) }) {
                    text(card.title, 0, 15f, weight = 600).maxLines = 3
                    ticking += dim(cardDetail(screen, index), 2)
                }
            }
        }
        screen.refusal?.let {
            body.heading("Last refusal")
            body.dim(it, 4)
        }
        if (askNotifications) {
            body.box(R.color.soft) {
                text("Without notifications you are not told that a request waits.", 0)
                button("Allow notifications") { act.allowNotifications() }
            }
        }
        if (screen.keysGone || screen.removed) {
            foot.button("Unpair & pair again", Tone.MAIN) { act.askRemove() }
        } else {
            if (screen.warmSeconds != null || screen.vaultOpen) {
                val actions = buildList {
                    if (screen.warmSeconds != null) {
                        val label = if (screen.vaultOpen) "Extend unlock" else "Unlock vault"
                        val tone = if (!screen.vaultOpen && screen.unlock) Tone.MAIN else Tone.PLAIN
                        add(pill(foot.context, if (screen.vaultBusy) "Working…" else label, tone, false, !screen.vaultBusy) {
                            pickVaultHours(foot.context, label, act::warmUnlock)
                        })
                    }
                    if (screen.vaultOpen) {
                        add(pill(foot.context, "Lock now", Tone.PLAIN, false, !screen.vaultBusy) {
                            if (screen.warmSeconds != null) act.lockVault()
                            else confirmLockNow(foot.context, act::lockVault)
                        })
                    }
                }
                if (actions.isNotEmpty()) foot.beside(actions)
            }
            foot.button(if (screen.busy) "Asking…" else "Check again", Tone.PLAIN, enabled = !screen.busy) {
                act.refresh()
            }
        }
    }

    fun cardDetail(screen: Screen.Home, index: Int): String =
        "${screen.cards[index].detail} · ${screen.left[index]} s left"

    fun approval(body: Column, foot: Column, screen: Screen.Approval, act: Actions) {
        val ended = screen.ended
        if (ended != null) {
            body.title(ended)
            body.status(screen.status.orEmpty(), ink = R.color.dim)
        } else {
            request(body, screen)
            screen.status?.let { foot.status(it, 0) }
        }
        if (screen.more > 0) body.dim(Texts.more(screen.more), 16)
        buttons(foot, screen.buttons, act)
    }

    private fun request(body: Column, screen: Screen.Approval) {
        screen.warning?.let { warning ->
            body.box(R.color.warnbg, top = 0, radius = 10, border = R.color.warn) {
                text(warning.title, 0, ink = R.color.warn, weight = 600).isAccessibilityHeading = true
                text(warning.text, 4, sp = 13f)
            }
        }
        if (screen.request.invalid != null) return
        val top = if (screen.warning == null) 0 else 14
        body.kicker("SSH login request", top)
        body.text(isolated(screen.server), 4, 28f, weight = 600).apply {
            isAccessibilityHeading = true
            letterSpacing = -0.015f
        }
        body.surfaceCard(top = 14) {
            metaRow("Session", isolated(screen.who), top = 0)
            metaRow("Key", isolated(screen.key), top = 8)
            if (screen.request.server == null) {
                screen.request.fingerprint?.let { metaRow("Host key", it, mono = true, top = 8) }
            }
        }
        body.box(R.color.card, top = 12, radius = 8, border = R.color.line) {
            kicker("Command, as the program reports it", 0)
            text(screen.command, 4, 12f).typeface = Typeface.MONOSPACE
        }
        screen.covers?.let { body.dim(it, 12, 13f) }
    }

    /** Text of a program or the PC, which keeps its own direction and does not turn what is around it. */
    private fun isolated(text: String) = "\u2068$text\u2069"

    /** In their order: the coloured button and the one beside it each on a line, the plain ones two by two. */
    private fun buttons(foot: Column, buttons: List<Act>, act: Actions) {
        fun click(press: Press) = when (press) {
            is Press.Allow -> act.approve(press.choice)
            Press.OtherTimes -> act.otherTimes()
            Press.Deny -> act.deny()
            Press.Done -> act.back()
        }
        fun make(button: Act): Button =
            pill(foot.context, button.label, button.tone, button.press is Press.Allow, true) { click(button.press) }
        var rest = buttons
        while (rest.isNotEmpty()) {
            val plain = rest.takeWhile { it.tone == Tone.PLAIN }
            plain.chunked(2).forEach { foot.beside(it.map(::make)) }
            rest = rest.drop(plain.size)
            rest.firstOrNull()?.let { foot.place(make(it), 9) }
            rest = rest.drop(1)
        }
    }

    fun countdownText(screen: Screen.Approval): String = screen.secondsLeft?.let { "$it s left" }.orEmpty()

    fun remove(body: Column, foot: Column, screen: Screen.Remove, act: Actions) {
        body.title("Unpair this phone?")
        body.dim("The phone's keys and what it stored are deleted. To pair again, scan a new code.", sp = 15f)
        screen.message?.let { body.status(it) }
        foot.button("Unpair", Tone.MAIN) { act.remove() }
        foot.button("Stay paired") { act.back() }
    }

    fun about(
        body: Column,
        foot: Column,
        version: String,
        paired: Boolean,
        notifications: String,
        act: Actions,
    ) {
        body.title(if (paired) "Settings" else "About Keygate")
        if (paired) {
            body.heading("This phone")
            body.dim(notifications, 4)
            body.button("Unpair this phone", Tone.PLAIN, top = 12) { act.askRemove() }
            body.heading("About Keygate")
        }
        body.dim("Version $version · MIT License · Universal Software", top = if (paired) 4 else 8, sp = 15f)
        body.text(
            "Open-source companion app for approving SSH logins on your own computer over your private network.",
            top = 12,
            sp = 15f,
        )
        body.heading("Links")
        body.button("Privacy Policy", Tone.PLAIN) {
            act.openUrl("https://github.com/universal-software-org/keygate/blob/main/PRIVACY.md")
        }
        body.button("GitHub Repository", Tone.PLAIN) {
            act.openUrl("https://github.com/universal-software-org/keygate")
        }
        body.button("Security Policy", Tone.PLAIN) {
            act.openUrl("https://github.com/universal-software-org/keygate/blob/main/SECURITY.md")
        }
        body.button("Third-Party Notices", Tone.PLAIN) {
            act.openUrl("https://github.com/universal-software-org/keygate/blob/main/THIRD-PARTY-NOTICES.txt")
        }
        foot.button("Back") { act.back() }
    }

    private fun pickVaultHours(context: Context, title: String, onPick: (Int) -> Unit) {
        val labels = arrayOf("1 hour", "4 hours", "8 hours", "20 hours")
        val hours = intArrayOf(1, 4, 8, 20)
        AlertDialog.Builder(context)
            .setTitle(title)
            .setItems(labels) { _, which -> onPick(hours[which]) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun confirmLockNow(context: Context, onConfirm: () -> Unit) {
        AlertDialog.Builder(context)
            .setTitle("Lock Keygate vault?")
            .setMessage("This locks the vault and ends all open approval windows on your PC.")
            .setPositiveButton("Lock now") { _, _ -> onConfirm() }
            .setNegativeButton("Cancel", null)
            .show()
    }
}
