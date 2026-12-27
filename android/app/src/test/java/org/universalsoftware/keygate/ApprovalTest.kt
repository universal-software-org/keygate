package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.model.*

/** The request's screen: what can be chosen, what a tap does and what is said afterwards. */
class ApprovalTest {
    @Test
    fun theChosenTimeIsWhatIsSignedAndSent() {
        val w = World().reading(request())
        w.model.approve(3600, w.finger)
        assertEquals("bytes 7 3600", w.finger.asked)
        assertEquals("Allow for 1 hour: github.com", w.finger.title)
        assertTrue("nothing is sent before the finger", w.pc.approved.isEmpty())
        w.finger.touch()
        assertEquals(listOf(Triple(7L, 3600, "signed bytes 7 3600")), w.pc.approved)
        assertEquals("Signed", w.approval.ended)
        assertEquals("The PC signed the login to github.com. Allowed for 1 hour.", w.approval.status)
        assertFalse(w.approval.open)
        assertFalse(w.approval.canDeny)
    }

    @Test
    fun nothingIsCalledSignedBeforeThePcSaysSo() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        assertFalse(w.approval.status!!.contains("Signed", ignoreCase = true))
        assertNull(w.approval.ended)
        w.io.auto = false
        w.finger.touch()
        assertEquals("Sending to the PC…", w.approval.status)
        assertNull(w.approval.ended)
        w.io.go()
        assertEquals("Signed", w.approval.ended)
    }

    @Test
    fun eachOutcomeIsSaidInItsOwnWords() {
        val expected = mapOf(
            Outcome.REFUSED to "This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked. Your answer signed nothing.",
            Outcome.GONE to "This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked. Your answer did nothing.",
            Outcome.NOT_ACCEPTED to "Not accepted by Keygate. Nothing was signed, and the request still waits.",
            Outcome.NO_ANSWER to "The PC did not answer, so it may or may not have signed. Look at History on the PC.",
        )
        for ((outcome, words) in expected) {
            val w = World().reading(request())
            w.pc.outcome = outcome
            w.model.approve(0, w.finger)
            w.finger.touch()
            assertEquals(outcome.name, words, w.approval.status)
            assertNotEquals(outcome.name, "Signed", w.approval.ended)
            assertFalse(words.contains("signed the login"))
        }
    }

    @Test
    fun aRequestThatHasEndedCountsDownNoLonger() {
        val w = World().reading(request())
        assertNotNull(w.approval.secondsLeft)
        w.model.approve(0, w.finger)
        w.finger.touch()
        assertNull(w.approval.secondsLeft)
    }

    @Test
    fun aRequestThatWasNotAcceptedCanBeAnsweredAgain() {
        val w = World().reading(request())
        w.pc.outcome = Outcome.NOT_ACCEPTED
        w.model.approve(0, w.finger)
        w.finger.touch()
        assertTrue(w.approval.open)
    }

    @Test
    fun aConnectionThatBreaksAfterSendingLeavesItUnknown() {
        val w = World().reading(request())
        w.pc.answerTrouble = Trouble.UNREACHABLE
        w.model.approve(0, w.finger)
        w.finger.touch()
        assertTrue(w.approval.status, w.approval.status!!.startsWith("The PC did not answer, so it may or may not have signed."))
    }

    @Test
    fun denyNeedsNoFingerAndSaysDenied() {
        val w = World().reading(request())
        w.pc.outcome = Outcome.REFUSED
        w.model.deny()
        assertEquals(1, w.pc.denied.size)
        assertNull(w.finger.asked)
        // The PC may have withdrawn it just before: what became of it is not known.
        assertEquals("Your denial was sent. The PC signed nothing for this request.", w.approval.status)
        assertFalse(w.approval.status!!.contains("Denied"))
    }

    @Test
    fun aCancelledFingerprintSignsAndSendsNothing() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.finger.cancel()
        assertTrue(w.pc.approved.isEmpty())
        assertEquals("No fingerprint, so nothing was signed.", w.approval.status)
        assertTrue(w.approval.open)
    }

    @Test
    fun aKeyThatStoppedWorkingIsSaid() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.keys.works = false
        w.finger.cancel()
        assertEquals(Model.KEYS_GONE, w.approval.status)
        w.model.back()
        assertTrue(w.home.keysGone)
        assertEquals(Model.KEYS_GONE, w.home.problem)
    }

    @Test
    fun aChoiceThatIsNotOfferedDoesNothing() {
        val w = World().reading(request(window = null, server = null))
        w.model.approve(3600, w.finger)
        assertNull(w.finger.asked)
        assertTrue(w.pc.signedFor.isEmpty())
    }

    @Test
    fun aRequestThatDidNotPassTheCheckCannotBeApprovedOnlyDenied() {
        val w = World().reading(request(invalid = "It is not an SSH login."))
        assertFalse(w.approval.open)
        assertTrue(w.approval.canDeny)
        w.model.approve(0, w.finger)
        assertNull(w.finger.asked)
        w.model.deny()
        assertEquals(1, w.pc.denied.size)
    }

    @Test
    fun rustsRefusalToBuildTheBytesIsShownAndNothingIsAsked() {
        val w = World().reading(request())
        w.pc.signTrouble = "This request has run out."
        w.model.approve(0, w.finger)
        assertNull(w.finger.asked)
        assertEquals("This request has run out.", w.approval.status)
        assertFalse(w.approval.open)
    }

    @Test
    fun tapsInTheFirstHalfSecondDoNotCount() {
        val w = World()
        w.pc.next = snapshot(request())
        w.model.resumed()
        w.model.openRequest(request().id)
        w.pass(499)
        w.model.approve(0, w.finger)
        w.model.deny()
        w.model.otherTimes()
        assertNull(w.finger.asked)
        assertTrue(w.pc.denied.isEmpty())
        assertFalse(w.approval.others)
        w.pass(1)
        w.model.approve(0, w.finger)
        assertNotNull(w.finger.asked)
    }

    @Test
    fun tapsDoNotCountWhenWhatIsUnderThemHasJustChanged() {
        val w = World().reading(request())
        w.model.otherTimes()
        w.model.approve(900, w.finger)
        assertNull("the list of times just appeared", w.finger.asked)
        w.pass(500)
        w.model.approve(900, w.finger)
        assertNotNull(w.finger.asked)

        // The screen comes back from the fingerprint prompt.
        w.finger.cancel()
        w.model.deny()
        assertTrue(w.pc.denied.isEmpty())
        w.pass(500)
        // And the window gets the focus again.
        w.model.shown()
        w.model.deny()
        assertTrue(w.pc.denied.isEmpty())
    }

    @Test
    fun aTapOnARequestThatHasJustOpenedDoesNotCount() {
        val w = World()
        w.pc.next = snapshot(request())
        w.model.resumed()
        w.pass(600)
        w.model.openRequest(request().id)
        w.model.approve(0, w.finger)
        w.model.deny()
        assertNull(w.finger.asked)
        assertTrue(w.pc.denied.isEmpty())
    }

    @Test
    fun whileOneAnswerIsOnItsWayThereIsNoOther() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.pass(600)
        w.model.deny()
        assertTrue("the finger is still asked for", w.pc.denied.isEmpty())
        w.io.auto = false
        w.finger.touch()
        w.pass(600)
        w.model.deny()
        w.io.go()
        assertTrue(w.pc.denied.isEmpty())
        assertEquals(1, w.pc.approved.size)
    }

    @Test
    fun theCountdownRunsAndAtZeroNothingCanBeChosen() {
        val w = World().reading(request(seconds = 30))
        assertEquals(30, w.approval.secondsLeft)
        w.pass(10_000)
        assertEquals(20, w.approval.secondsLeft)
        w.pass(20_000)
        assertNull(w.approval.secondsLeft)
        assertFalse(w.approval.open)
        assertEquals("The time ran out. Nothing was signed.", w.approval.status)
        w.model.approve(0, w.finger)
        assertNull(w.finger.asked)
    }

    @Test
    fun aFingerAfterTheTimeRanOutSendsNothing() {
        val w = World().reading(request(seconds = 5))
        w.model.approve(0, w.finger)
        w.time.ms += 6000
        w.finger.touch()
        assertTrue(w.pc.approved.isEmpty())
        assertEquals("The time ran out. Nothing was sent.", w.approval.status)
    }

    @Test
    fun aNewRequestDoesNotReplaceTheOneBeingRead() {
        val w = World().reading(request(id = 1))
        w.pc.next = snapshot(request(id = 2, handle = 8), request(id = 1))
        w.model.openWaiting()
        w.model.refresh()
        assertEquals(1.toByte(), w.approval.request.id[0])
        assertEquals(1, w.approval.more)
        assertTrue(w.approval.open)
    }

    @Test
    fun aRequestThatIsGoneIsNoLongerOffered() {
        val w = World().reading(request())
        w.pc.next = snapshot()
        w.model.refresh()
        assertEquals("This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked.", w.approval.status)
        assertFalse(w.approval.open)
    }

    @Test
    fun aRequestThatThePcChangedIsNotSigned() {
        for (changed in listOf(request(handle = 99), request(invalid = "no"))) {
            val w = World().reading(request())
            w.pc.next = snapshot(changed)
            w.model.refresh()
            w.pass(600)
            assertFalse(w.approval.open)
            assertEquals("The content shown stays", 7L, w.approval.request.handle)
            w.model.approve(0, w.finger)
            assertNull(w.finger.asked)
        }
    }

    @Test
    fun theRequestCannotBeLeftWhileItsAnswerIsOnItsWay() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.model.back()
        assertTrue(w.screen is Screen.Approval)
        assertFalse(w.approval.canDeny)
        w.model.deny()
        assertTrue(w.pc.denied.isEmpty())
    }

    @Test
    fun aRequestThatEndsWhileTheFingerIsAskedForTakesThePromptAway() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.pc.next = snapshot()
        w.model.refresh()
        assertEquals(1, w.finger.abandoned)
        assertEquals("This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked.", w.approval.status)
        assertFalse(w.approval.open)
        assertFalse(w.approval.canDeny)
        // Even a finger that was already on the sensor sends nothing.
        w.finger.touch()
        assertTrue(w.pc.approved.isEmpty())
        assertEquals("This phone can’t answer it any more: it was answered elsewhere, ran out, or Keygate was locked.", w.approval.status)
        w.model.back()
        assertTrue(w.screen is Screen.Home)
    }

    @Test
    fun aListThatStillHasTheRequestLeavesTheFingerprintPrompt() {
        val w = World().reading(request())
        w.model.approve(0, w.finger)
        w.model.refresh()
        assertEquals(0, w.finger.abandoned)
        w.finger.touch()
        assertEquals(1, w.pc.approved.size)
    }

    @Test
    fun aRequestAskedAgainAfterAnUnlockIsApprovedAsANewOne() {
        val w = World().reading(request(id = 1, handle = 7))
        w.pc.next = snapshot(unlocked = null, unlockAsked = 90)
        w.model.refresh()
        assertFalse(w.approval.open)
        w.pc.next = snapshot(request(id = 2, handle = 8))
        w.model.openWaiting()
        w.model.refresh()
        assertEquals("the tap opens what waits now", 8L, w.approval.request.handle)
        assertNull(w.approval.status)
        w.model.approve(0, w.finger)
        assertNull("what has just appeared does not count", w.finger.asked)
        w.pass(600)
        w.model.approve(0, w.finger)
        w.finger.touch()
        assertEquals(listOf(Triple(8L, 0, "signed bytes 8 0")), w.pc.approved)
    }

    @Test
    fun aClosedRequestStaysUntilANotificationIsTapped() {
        val w = World().reading(request(id = 1))
        w.pc.next = snapshot(request(id = 2, handle = 8))
        // The first answer closes it; the next finds it closed.
        w.model.refresh()
        w.model.refresh()
        assertEquals(7L, w.approval.request.handle)
    }
}
