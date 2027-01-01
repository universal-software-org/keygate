package org.universalsoftware.keygate.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.widget.Button
import android.widget.CheckBox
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
    fun showList()
    fun takeList()
    fun askRemove()
    fun remove()
    fun allowNotifications()
    fun openAbout()
    fun openUrl(url: String)
}

/** Each screen puts its text into `body`, which scrolls, and its buttons into `foot`, which stays at the bottom. */
object Screens {
    fun welcome(body: Column, foot: Column, screen: Screen.Welcome, act: Actions) {
        body.mark()
        body.title("Approve SSH logins on your phone", 16)
        body.dim("See who wants to log in where, and decide with your fingerprint.", sp = 15f)
        val allowWarm = CheckBox(body.context).apply {
            text = "Allow unlocking PC vault from this phone"
            isChecked = false
            setTextColor(body.context.getColor(R.color.ink))
        }
        body.addView(allowWarm)
        screen.message?.let { message -> body.box(R.color.soft) { status(message, 0) } }
        foot.button("Pair with your PC", Tone.MAIN) { act.pair(allowWarm.isChecked) }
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
            body.box(if (danger) R.color.warnbg else R.color.soft, top = 0) {
                status(problem, 0, if (danger) R.color.warn else R.color.ink)
            }
        }
        body.title(screen.headline, if (screen.problem == null) 0 else 16)
        if (screen.unlock) body.dim(Texts.UNLOCK_DETAIL, sp = 15f)
        if (screen.listChanged) {
            body.box(R.color.soft) {
                status("The PC's list of keys and servers changed. The old list is used until you take the new one.", 0)
                button("Show what changed") { act.showList() }
            }
        }
        screen.cards.forEachIndexed { index, card ->
            body.tile(!screen.keysGone, { act.open(screen.requests[index]) }) {
                text(card.title, 0, 15f, weight = 600).maxLines = 3
                ticking += dim(cardDetail(screen, index), 2)
            }
        }
        screen.refusal?.let {
            body.heading("Last refusal")
            body.dim(it, 4)
        }
        body.heading("Your PC")
        body.dim(screen.vault, 4)
        body.dim(screen.notifications, 4)
        if (!screen.keysGone && (screen.warmSeconds != null || screen.vaultOpen)) {
            val actions = buildList {
                if (screen.warmSeconds != null) {
                    val label = if (screen.vaultOpen) "Refresh vault" else "Unlock vault"
                    val tone = if (!screen.vaultOpen && screen.unlock) Tone.MAIN else Tone.PLAIN
                    add(pill(foot.context, if (screen.vaultBusy) "Working…" else label, tone, false, !screen.vaultBusy) {
                        pickVaultHours(foot.context, label, act::warmUnlock)
                    })
                }
                if (screen.vaultOpen) {
                    add(pill(foot.context, "Lock now", Tone.PLAIN, false, !screen.vaultBusy) {
                        confirmLockNow(foot.context, act::lockVault)
                    })
                }
            }
            if (actions.isNotEmpty()) foot.beside(actions)
        }
        if (askNotifications) {
            body.box(R.color.soft) {
                text("Without notifications you are not told that a request waits.", 0)
                button("Allow notifications") { act.allowNotifications() }
            }
        }
        foot.beside(
            listOf(
                pill(foot.context, if (screen.busy) "Asking…" else "Refresh", Tone.PLAIN, false, !screen.busy) {
                    act.refresh()
                },
                pill(foot.context, "Unpair", Tone.PLAIN, false, true) { act.askRemove() },
            ),
        )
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
            body.box(R.color.warnbg, top = 0) {
                text(warning.title, 0, ink = R.color.warn, weight = 600).isAccessibilityHeading = true
                text(warning.text, 2)
            }
        }
        if (screen.request.invalid != null) return
        val top = if (screen.warning == null) 0 else 12
        body.dim(sentence(isolated(screen.who), " wants to log in to", body), top, 15f)
        body.text(isolated(screen.server), 3, 29f, weight = 600).isAccessibilityHeading = true
        body.dim(sentence("with the key ", isolated(screen.key), body), 6, 15f)
        if (screen.request.server == null) {
            screen.request.fingerprint?.let { body.dim("Server’s key: $it", 6, 12f).typeface = Typeface.MONOSPACE }
        }
        body.box(R.color.soft, top = 14) {
            dim("Command, as the program reports it", 0, 12f)
            text(screen.command, 2, 12f).typeface = Typeface.MONOSPACE
        }
        screen.covers?.let { body.dim(it, 12, 13f) }
    }

    /** Text of a program or the PC, which keeps its own direction and does not turn what is around it. */
    private fun isolated(text: String) = "\u2068$text\u2069"

    /** The sentence of a request: the names stand out, the words between them do not. */
    private fun sentence(first: String, second: String, column: Column): CharSequence {
        val name = if (first.startsWith("\u2068")) first else second
        val text = SpannableStringBuilder(first).append(second)
        val start = text.indexOf(name)
        for (span in listOf(StyleSpan(Typeface.BOLD), ForegroundColorSpan(column.context.getColor(R.color.ink)))) {
            text.setSpan(span, start, start + name.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return text
    }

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

    /** Returns the button that takes the list. */
    fun keys(body: Column, foot: Column, screen: Screen.Keys, act: Actions): Button {
        body.title(if (screen.first) "Keys and servers" else "The list changed")
        body.dim(
            if (screen.first) {
                "Your PC sent this list of your keys and the servers they are for. The app names servers from this list only."
            } else {
                "Take the new list only if you changed keys or servers on the PC."
            },
            sp = 15f,
        )
        screen.lines.forEach { line ->
            body.box(R.color.card, top = 8, radius = 10, border = R.color.line) { text(Texts.oneLine(line), 0, 13f) }
        }
        screen.message?.let { foot.status(it, 0) }
        val take = foot.button("These are right", Tone.MAIN, finger = true, enabled = screen.seen) { act.takeList() }
        foot.button("Not now") { act.back() }
        return take
    }

    fun remove(body: Column, foot: Column, screen: Screen.Remove, act: Actions) {
        body.title("Unpair this phone?")
        body.dim("The phone's keys and what it stored are deleted. To pair again, scan a new code.", sp = 15f)
        screen.message?.let { body.status(it) }
        foot.button("Unpair", Tone.MAIN) { act.remove() }
        foot.button("Stay paired") { act.back() }
    }

    fun about(body: Column, foot: Column, version: String, act: Actions) {
        body.title("About Keygate")
        body.dim("Version $version · MIT License · Universal Software", sp = 15f)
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
