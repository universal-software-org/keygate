package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.model.*

/** What the screens say and which buttons they have, the coloured one first of all. */
class LookTest {
    private fun allow(choice: Int, label: String, tone: Tone) = Act(Press.Allow(choice), label, tone)
    private val deny = Act(Press.Deny, "Deny", Tone.PLAIN)
    private val other = Act(Press.OtherTimes, "Other times", Tone.PLAIN)
    private val mainDeny = Act(Press.Deny, "Deny", Tone.MAIN)

    @Test
    fun theKeysTimeIsTheColouredButtonWithOnceBesideIt() {
        val w = World().reading(request(window = 14400))
        assertEquals(
            listOf(
                allow(14400, "Allow for 4 hours", Tone.MAIN), allow(0, "Allow once", Tone.SECOND), other, deny,
            ),
            w.approval.buttons,
        )
        assertNull(w.approval.warning)
    }

    @Test
    fun otherTimesComeAboveAndMoveNoButton() {
        val w = World().reading(request(window = 14400))
        w.model.otherTimes()
        assertEquals(
            listOf("Allow for 15 min", "Allow for 1 hour", "Allow for 8 hours", "Allow for 20 hours", "Allow for 4 hours",
                "Allow once", "Deny"),
            w.approval.buttons.map { it.label },
        )
        assertEquals(listOf(Tone.MAIN, Tone.SECOND), w.approval.buttons.map { it.tone }.filter { it != Tone.PLAIN })
    }

    @Test
    fun whatATimeIsForIsSaidOnlyWhereOneIsOffered() {
        assertTrue(World().reading(request()).approval.covers!!.contains("this session to this server with this key"))
        val shared = World().reading(request(shared = true)).approval.covers!!
        assertTrue(shared, shared.contains("every session on your PC that logs in to this server with this key"))
        for (without in listOf(request(window = null), request(server = null), request(invalid = "No."))) {
            assertNull(World().reading(without).approval.covers)
        }
    }

    @Test
    fun withoutATimeOnceIsTheColouredButton() {
        val w = World().reading(request(window = null))
        assertEquals(listOf(allow(0, "Allow once", Tone.MAIN), deny), w.approval.buttons)
        // Nor a time that is not among the choices.
        val odd = World().reading(request().copy(choices = listOf(0)))
        assertEquals(listOf("Allow once", "Deny"), odd.approval.buttons.map { it.label })
    }

    @Test
    fun anUnknownServerColoursDenyAndOffersNoTime() {
        // Even a time that came with it, which Rust does not do.
        val w = World().reading(request(server = null, window = 3600))
        assertEquals(listOf(mainDeny, allow(0, "Allow once", Tone.PLAIN)), w.approval.buttons)
        assertEquals("Unknown server", w.approval.warning!!.title)
        assertEquals(
            "This server is not on your list. Deny it unless you expected exactly this login.",
            w.approval.warning!!.text,
        )
        assertEquals("a server Keygate doesn’t know", w.approval.server)
    }

    @Test
    fun aServerThatDidNotProveItselfIsSaidSo() {
        val w = World().reading(request(server = null, window = null).copy(fingerprint = null))
        assertEquals("Unknown server", w.approval.warning!!.title)
        assertTrue(w.approval.warning!!.text.startsWith("This server did not prove who it is."))
    }

    @Test
    fun aServerOfAnotherKeyIsNotTheServerForThisKey() {
        val w = World()
        w.pc.lines = listOf("Key github (SHA256:k)", "nas → server nas.home (SHA256:abc)")
        w.reading(request(server = null, window = null))
        assertEquals("Not the server for this key", w.approval.warning!!.title)
        assertEquals("a server this key is not for", w.approval.server)
        assertEquals(mainDeny, w.approval.buttons.first())
        w.model.back()
        assertEquals("Not the server for this key", w.home.cards.single().title)
    }

    @Test
    fun aKeysFingerprintOrAShorterOneIsNotAServerOnTheList() {
        for (line in listOf("Key github (SHA256:abc)", "nas → server nas.home (SHA256:abcd)")) {
            val w = World()
            w.pc.lines = listOf(line)
            w.reading(request(server = null, window = null))
            assertEquals(line, "Unknown server", w.approval.warning!!.title)
        }
    }

    @Test
    fun aRequestThatDidNotPassTheCheckHasOnlyDeny() {
        val w = World().reading(request(invalid = "It is not an SSH login."))
        assertEquals(listOf(mainDeny), w.approval.buttons)
        assertEquals("Did not pass the check", w.approval.warning!!.title)
        assertEquals("It is not an SSH login. It can only be denied.", w.approval.warning!!.text)
    }

    @Test
    fun whileAnAnswerIsMadeThereAreNoButtonsAndAfterItOnlyDone() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        assertEquals(emptyList<Act>(), w.approval.buttons)
        w.finger.touch()
        assertEquals(listOf(Act(Press.Done, "Done", Tone.MAIN)), w.approval.buttons)
        assertEquals("The PC signed the login to github.com. Allowed once.", w.approval.status)
    }

    @Test
    fun eachEndHasItsOwnHeading() {
        val headings = Outcome.entries.filter { it != Outcome.NOT_ACCEPTED }.map {
            val w = World().reading(request())
            w.pc.outcome = it
            w.model.approve(0, w.finger)
            w.finger.touch()
            w.approval.ended
        }
        assertEquals(listOf("Signed", "No longer open", "No longer open", "No answer from the PC"), headings)
        val denied = World().reading(request())
        denied.pc.outcome = Outcome.REFUSED
        denied.model.deny()
        assertEquals("Denial sent", denied.approval.ended)
        val late = World().reading(request(seconds = 5))
        late.pass(5000)
        assertEquals("Time ran out", late.approval.ended)
        val gone = World().reading(request())
        gone.pc.next = snapshot()
        gone.model.refresh()
        assertEquals("No longer open", gone.approval.ended)
    }

    @Test
    fun aLostAnswerIsNotKnown() {
        for (trouble in Trouble.entries) {
            val w = World().reading(request())
            w.pc.answerTrouble = trouble
            w.model.approve(0, w.finger)
            w.finger.touch()
            assertEquals(trouble.name, "No answer from the PC", w.approval.ended)
        }
    }

    @Test
    fun reportedTextIsOneLineAndCannotReorderOrPushAway() {
        val w = World().reading(
            request().copy(
                session = "a\u202eb\u200f\n\n\nc" + " ".repeat(300) + "d [0badcafe]",
                command = "ssh git@github.com\nAllow once\u2028Deny\u2067x\u0007",
                server = "git\nhub\u202e.com",
                key = "my\u200ekey",
            ),
        )
        assertEquals("ab c d [0badcafe]", w.approval.who)
        assertEquals("ssh git@github.com ⏎ Allow once ⏎ Denyx", w.approval.command)
        assertEquals("git hub.com", w.approval.server)
        assertEquals("mykey", w.approval.key)
        w.model.approve(0, w.finger)
        assertEquals("Allow once: git hub.com", w.finger.title)
        assertEquals("Key mykey", w.finger.detail)
    }

    @Test
    fun aLongSessionNameIsCutAndKeepsItsKey() {
        val w = World().reading(request().copy(session = "x".repeat(200) + " [0badcafe]", command = "y".repeat(2000)))
        assertEquals("x".repeat(24) + "… [0badcafe]", w.approval.who)
        assertEquals("y".repeat(2000), w.approval.command)
    }

    @Test
    fun marksStackedOnALetterAreCut() {
        assertEquals("e\u0301\u0301f", Texts.oneLine("e" + "\u0301".repeat(50) + "f"))
        assertEquals("😀 ok", Texts.oneLine("😀\u00a0\u3000ok"))
    }

    @Test
    fun noProvenSessionIsSaid() {
        val w = World().reading(request(window = null).copy(session = null, command = ""))
        assertEquals("An unknown program", w.approval.who)
        assertEquals("(none)", w.approval.command)
    }

    @Test
    fun moreThatWaitsIsCounted() {
        assertEquals("1 more request waits.", Texts.more(1))
        assertEquals("2 more requests wait.", Texts.more(2))
    }

    @Test
    fun theHomeScreenSaysHowManyWaitAndCountsEach() {
        val w = World()
        w.io.auto = false
        w.model.resumed()
        assertEquals("Asking the PC…", w.home.headline)
        w.pc.next = snapshot(request(seconds = 71), request(id = 2, invalid = "bad", seconds = 30))
        w.io.go()
        assertEquals("2 requests wait", w.home.headline)
        assertEquals(
            listOf(
                Card("github.com", "claude [00000000] · key github"),
                Card("A request that did not pass the check", "It can only be denied"),
            ),
            w.home.cards,
        )
        assertEquals(listOf(71, 30), w.home.left)
        w.pass(40_000)
        assertEquals("1 request waits", w.home.headline)
        assertEquals(listOf(31), w.home.left)
        w.pass(40_000)
        assertEquals("No requests", w.home.headline)
    }

    @Test
    fun aProblemLeavesWhatWaitsUnknownAndOnlyADangerIsRed() {
        for (trouble in Trouble.entries) {
            val w = World()
            w.pc.trouble = trouble
            w.model.resumed()
            assertEquals("Can’t check for requests", w.home.headline)
            assertEquals("The PC has not answered yet.", w.home.vault)
            assertEquals(trouble.name, trouble == Trouble.WRONG_CERTIFICATE, w.home.danger)
        }
    }

    @Test
    fun theUnlockHeadsTheHomeScreen() {
        val w = World()
        w.pc.next = snapshot(unlocked = null, unlockAsked = 90)
        w.model.resumed()
        assertEquals("Unlock Keygate on the PC", w.home.headline)
    }

    @Test
    fun anUnlockThatIsOverAndKeysThatAreNotInItAreSaid() {
        val w = World()
        w.pc.next = snapshot(unlocked = 60).copy(missing = 1)
        w.model.resumed()
        assertEquals("Unlocked until time(${w.time.ms + 60_000}). 1 key is not in it.", w.home.vault)
        w.pass(60_000)
        assertEquals("The unlock time is over.", w.home.vault)
        w.pc.next = snapshot().copy(missing = 2)
        w.model.refresh()
        assertTrue(w.home.vault.endsWith(". 2 keys are not in it."))
    }
}
