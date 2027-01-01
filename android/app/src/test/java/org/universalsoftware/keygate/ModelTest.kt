package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.model.*

/** Pairing, the home screen, keygate's list and removing the pairing. */
class ModelTest {
    private fun scanning(): World {
        val w = World(paired = null)
        w.model.startScan()
        return w
    }

    @Test
    fun pairingShowsTheCodeThenWaitsForThePc() {
        val w = scanning()
        w.model.scanned("keygate-pair-1|x")
        assertEquals("ABCD-EFGH-JKLM", (w.screen as Screen.Compare).code)
        w.pass(1000)
        assertTrue(w.screen is Screen.Compare)
        assertNull("not paired before the PC says so", w.store.pairing)
        w.pc.status = byteArrayOf(5)
        w.pc.next = snapshot(request(), changes = listOf("New: key"))
        w.pass(1000)
        val paired = w.store.pairing!!
        assertArrayEquals(byteArrayOf(5), paired.id)
        assertArrayEquals(byteArrayOf(4, 1), paired.approval)
        assertEquals("", paired.list)
        assertEquals(1, w.push.registered)
        // The list is asked for first, and confirmed with the finger.
        assertEquals(listOf("line of LIST"), (w.screen as Screen.Keys).lines)
    }

    @Test
    fun anotherCodeIsSaidAndScanningGoesOn() {
        val w = scanning()
        w.model.scanned("https://example.org")
        assertEquals("This is not a Keygate pairing code.", (w.screen as Screen.Scan).message)
        assertEquals(0, w.keys.made)
    }

    @Test
    fun aPhoneWithoutSecureHardwareIsNotPaired() {
        val w = scanning()
        w.keys.refusal = "no secure hardware"
        w.model.scanned("keygate")
        assertEquals("no secure hardware", (w.screen as Screen.Welcome).message)
        assertNull(w.store.pairing)
    }

    @Test
    fun theNoteAboutASoftwareKeyIsOnScreen() {
        val w = scanning()
        w.keys.note = "DEBUG BUILD"
        w.model.scanned("keygate")
        assertEquals("DEBUG BUILD", (w.screen as Screen.Compare).note)
    }

    @Test
    fun aRefusedOrLateOrAbandonedPairingLeavesNoKeys() {
        val refused = scanning()
        refused.model.scanned("keygate")
        refused.pc.status = ByteArray(0)
        refused.pass(1000)
        assertEquals("Refused at the PC.", (refused.screen as Screen.Welcome).message)

        val late = scanning()
        late.model.scanned("keygate")
        late.pass(240_000)
        assertTrue((late.screen as Screen.Welcome).message!!.startsWith("Not confirmed"))

        val left = scanning()
        left.model.scanned("keygate")
        left.model.back()

        for (w in listOf(refused, late, left)) {
            assertTrue(w.screen is Screen.Welcome)
            assertNull(w.store.pairing)
            assertEquals(1, w.keys.deleted)
        }
    }

    @Test
    fun anAnswerThatComesAfterCancellingIsDropped() {
        val w = scanning()
        w.io.auto = false
        w.model.scanned("keygate")
        w.model.cancelPairing()
        w.io.go()
        assertTrue(w.screen is Screen.Welcome)
    }

    @Test
    fun aCodeThePcDoesNotTakeSaysToMakeANewOne() {
        val w = scanning()
        w.pc.pairTrouble = Trouble.REMOVED
        w.model.scanned("keygate")
        assertEquals(Model.CODE_REFUSED, (w.screen as Screen.Welcome).message)
    }

    @Test
    fun aPairedAppGivesThePcItsPushAddressEachTimeItIsOpened() {
        val w = World()
        w.model.resumed()
        w.model.resumed()
        assertEquals(2, w.push.registered)
        val unpaired = World(paired = null)
        unpaired.model.resumed()
        assertEquals(0, unpaired.push.registered)
    }

    @Test
    fun theUnlockTimeCountsFromWhenThePcWasAsked() {
        val w = World()
        w.io.auto = false
        w.model.resumed()
        val asked = w.time.ms
        w.time.ms += 5_000
        w.io.go()
        assertEquals("Unlocked until time(${asked + 7_200_000}).", w.home.vault)
    }

    @Test
    fun aDangerIsOverWhenThePcAnswersAsItShould() {
        val w = World()
        w.pc.trouble = Trouble.WRONG_CERTIFICATE
        w.model.resumed()
        assertTrue(w.home.danger)
        w.pc.trouble = null
        w.model.refresh()
        assertFalse(w.home.danger)
        assertNull(w.home.problem)
    }

    @Test
    fun openingTheAppAsksThePc() {
        val w = World()
        w.pc.next = snapshot(request(), refused = Refusal("github", true, 30))
        w.model.resumed()
        assertEquals("Unlocked until time(${w.time.ms + 7_200_000}).", w.home.vault)
        assertEquals(1, w.home.requests.size)
        assertEquals(
            "Refused just now: a request for github, because Keygate and the screen were locked.",
            w.home.refusal,
        )
        assertEquals("Notifications: on.", w.home.notifications)
        assertFalse(w.home.listChanged)
    }

    @Test
    fun aLockedVaultIsSaid() {
        val w = World()
        w.pc.next = snapshot(unlocked = null)
        w.model.resumed()
        assertEquals("Locked. Nothing can be allowed until you unlock Keygate on the PC.", w.home.vault)
    }

    @Test
    fun eachTroubleHasItsOwnWords() {
        val words = Trouble.entries.map {
            val w = World()
            w.pc.trouble = it
            w.model.resumed()
            w.home.problem!!
        }
        assertEquals(Trouble.entries.size, words.toSet().size)
        assertTrue(words[Trouble.UNREACHABLE.ordinal].contains("Tailscale"))
        assertTrue(words[Trouble.WRONG_CERTIFICATE.ordinal].startsWith("This is not the PC you paired with"))
        assertTrue(words[Trouble.REMOVED.ordinal].contains("removed"))
    }

    @Test
    fun aRequestThatRanOutLeavesTheList() {
        val w = World()
        w.pc.next = snapshot(request(seconds = 10))
        w.model.resumed()
        w.pass(11_000)
        assertTrue(w.home.requests.isEmpty())
    }

    @Test
    fun aTappedNotificationOpensTheWaitingRequest() {
        val w = World()
        w.pc.next = snapshot(request())
        w.model.openWaiting()
        w.model.resumed()
        assertEquals(7L, w.approval.request.handle)
    }

    @Test
    fun aRefreshWhileOneRunsIsNotLost() {
        val w = World()
        w.io.auto = false
        w.model.resumed()
        w.model.refresh()
        w.pc.next = snapshot(request())
        w.io.go()
        assertEquals(2, w.pc.fetches)
        assertEquals(1, w.home.requests.size)
    }

    private fun changed(): World {
        val w = World()
        w.pc.next = snapshot(list = "NEW", changes = listOf("New: server x (SHA256:y)"))
        w.model.resumed()
        return w
    }

    @Test
    fun aChangedListIsNotTakenByItself() {
        val w = changed()
        assertTrue(w.home.listChanged)
        w.model.refresh()
        assertEquals("LIST", w.store.pairing!!.list)
        assertEquals("LIST", w.pc.lastKnown)
    }

    @Test
    fun aChangedListIsShownAndTakenOnlyWithTheFinger() {
        val w = changed()
        w.model.showList()
        w.model.listSeen()
        assertEquals(listOf("New: server x (SHA256:y)"), (w.screen as Screen.Keys).lines)
        w.pass(600)
        w.model.takeList(w.finger)
        assertEquals("LIST", w.store.pairing!!.list)
        w.finger.answer(false)
        assertEquals("LIST", w.store.pairing!!.list)
        assertEquals("Not taken.", (w.screen as Screen.Keys).message)
        w.pass(600)
        w.model.takeList(w.finger)
        w.finger.answer(true)
        assertEquals("NEW", w.store.pairing!!.list)
        assertEquals("NEW", w.pc.lastKnown)
    }

    @Test
    fun aListThatChangedAgainWhileBeingReadIsNotTaken() {
        val w = changed()
        w.model.showList()
        w.model.listSeen()
        w.pass(600)
        w.model.takeList(w.finger)
        w.pc.next = snapshot(list = "NEWER", changes = listOf("New: other"))
        w.model.refresh()
        w.finger.answer(true)
        assertEquals("LIST", w.store.pairing!!.list)
    }

    @Test
    fun aListThatChangedBeforeTheButtonWasPressedIsNotTaken() {
        val w = changed()
        w.model.showList()
        w.model.listSeen()
        w.pc.next = snapshot(list = "NEWER", changes = listOf("New: other"))
        w.model.refresh()
        assertEquals("still what was read", listOf("New: server x (SHA256:y)"), (w.screen as Screen.Keys).lines)
        w.pass(600)
        w.model.takeList(w.finger)
        assertFalse("no finger is asked for", w.finger.asksToConfirm)
        assertEquals("LIST", w.store.pairing!!.list)
        assertTrue(w.home.listChanged)
    }

    @Test
    fun aTapOnAListThatHasJustAppearedDoesNotCount() {
        val w = changed()
        w.pass(600)
        w.model.showList()
        w.model.listSeen()
        w.model.takeList(w.finger)
        assertFalse(w.finger.asksToConfirm)
    }

    @Test
    fun aListIsNotTakenBeforeItsEndWasOnTheScreen() {
        val w = changed()
        w.model.showList()
        w.pass(600)
        w.model.takeList(w.finger)
        assertFalse("no finger is asked for", w.finger.asksToConfirm)
        assertFalse((w.screen as Screen.Keys).seen)
        w.model.listSeen()
        assertTrue((w.screen as Screen.Keys).seen)
        w.model.takeList(w.finger)
        assertFalse("the button has only just begun to count", w.finger.asksToConfirm)
        w.pass(600)
        w.model.takeList(w.finger)
        assertTrue(w.finger.asksToConfirm)
    }

    @Test
    fun aFingerForAListAfterThePairingWasRemovedTakesNothing() {
        val w = changed()
        w.model.showList()
        w.model.listSeen()
        w.pass(600)
        w.model.takeList(w.finger)
        w.model.back()
        w.model.askRemove()
        w.pass(600)
        w.model.remove()
        w.finger.answer(true)
        assertNull(w.store.pairing)
        assertTrue(w.screen is Screen.Welcome)
    }

    @Test
    fun tappingANotificationFromAboutOpensTheWaitingRequest() {
        val w = World()
        w.model.openAbout()
        assertTrue(w.screen is Screen.About)
        val req = request()
        w.pc.next = snapshot(req)
        w.model.openWaiting()
        w.model.refresh()
        assertTrue("should open the waiting request from About", w.screen is Screen.Approval)
    }

    @Test
    fun removingNeedsASecondTapAndDeletesEverything() {
        val w = World()
        w.model.askRemove()
        w.model.remove()
        assertNotNull("too soon", w.store.pairing)
        w.pass(600)
        w.model.remove()
        assertNull(w.store.pairing)
        assertEquals(1, w.keys.deleted)
        assertEquals(1, w.push.forgotten)
        assertNull(w.heard.last())
        assertTrue(w.screen is Screen.Welcome)
        val before = w.pc.fetches
        w.model.refresh()
        assertEquals(before, w.pc.fetches)
    }

    @Test
    fun removingStillDeletesKeysAndPairingIfPushForgetFails() {
        val w = World()
        w.push.failForget = true
        w.model.askRemove()
        w.pass(600)
        w.model.remove()
        assertNull(w.store.pairing)
        assertEquals(1, w.keys.deleted)
        assertEquals(1, w.push.forgotten)
        assertTrue(w.screen is Screen.Welcome)
    }

    @Test
    fun aKeyThatTheUnlockedVaultLacksIsSaid() {
        val w = World()
        w.pc.next = snapshot(refused = Refusal("github", false, 30))
        w.model.resumed()
        assertEquals(
            "Refused just now: a request for github, because this key is not ready for the phone. Refresh Keygate on the PC.",
            w.home.refusal,
        )
    }

    @Test
    fun aRequestThatWaitsForTheUnlockIsSaidWhileItLasts() {
        val w = World()
        w.pc.next = snapshot(unlocked = null, unlockAsked = 90)
        w.model.resumed()
        assertTrue(w.home.unlock)
        assertEquals("Unlock Keygate on the PC", Texts.UNLOCK_TITLE)
        assertEquals(
            "A request waits there. It cannot be allowed until Keygate is unlocked with Windows Hello.",
            Texts.UNLOCK_DETAIL,
        )
        w.pass(89_000)
        assertTrue(w.home.unlock)
        w.pass(1000)
        assertFalse(w.home.unlock)
    }

    @Test
    fun aRequestThatIsHereNeedsNoUnlock() {
        val w = World()
        w.pc.next = snapshot(request(), unlockAsked = 90)
        w.model.resumed()
        assertFalse(w.home.unlock)
        w.pc.next = snapshot()
        w.model.refresh()
        assertFalse(w.home.unlock)
    }

    @Test
    fun authenticatedStateRefreshesStoredEndpointsAndPreservesRemoteRoute() {
        val w = World()
        val tailscale = Endpoint("100.82.101.53", 7390)
        val oldLan = Endpoint("192.168.51.14", 7390)
        w.store.pairing = w.store.pairing!!.copy(endpoints = listOf(oldLan, tailscale))

        // Fetch at home while Tailscale is temporarily down: fresh LAN IP is promoted, but Tailscale 100.x is preserved.
        val newLan = Endpoint("192.168.51.99", 7390)
        val mdns = Endpoint("normandy.local", 7390)
        w.pc.next = snapshot().copy(endpoints = listOf(newLan, mdns))
        w.model.resumed()
        assertEquals(listOf(newLan, mdns, tailscale, oldLan), w.store.pairing?.endpoints)
        assertEquals("192.168.51.99", w.store.pairing?.address)
        assertEquals(7390, w.store.pairing?.port)
    }

    @Test
    fun byteArrayModelsCompareByContent() {
        val req1 = Request(id = byteArrayOf(1, 2, 3), secondsLeft = 30, handle = 7, key = "github")
        val req2 = Request(id = byteArrayOf(1, 2, 3), secondsLeft = 30, handle = 7, key = "github")
        val reqDiff = Request(id = byteArrayOf(1, 2, 4), secondsLeft = 30, handle = 7, key = "github")
        assertEquals(req1, req2)
        assertEquals(req1.hashCode(), req2.hashCode())
        assertNotEquals(req1, reqDiff)

        val warm1 = WarmOffer(1L, byteArrayOf(10), byteArrayOf(20), byteArrayOf(30), byteArrayOf(40), 60)
        val warm2 = WarmOffer(1L, byteArrayOf(10), byteArrayOf(20), byteArrayOf(30), byteArrayOf(40), 60)
        val warmDiff = WarmOffer(1L, byteArrayOf(10), byteArrayOf(20), byteArrayOf(30), byteArrayOf(41), 60)
        assertEquals(warm1, warm2)
        assertEquals(warm1.hashCode(), warm2.hashCode())
        assertNotEquals(warm1, warmDiff)

        val pair1 = Pairing(byteArrayOf(5), "10.0.0.1", 7390, byteArrayOf(6), byteArrayOf(7))
        val pair2 = Pairing(byteArrayOf(5), "10.0.0.1", 7390, byteArrayOf(6), byteArrayOf(7))
        val pairDiff = Pairing(byteArrayOf(5), "10.0.0.1", 7390, byteArrayOf(6), byteArrayOf(8))
        assertEquals(pair1, pair2)
        assertEquals(pair1.hashCode(), pair2.hashCode())
        assertNotEquals(pair1, pairDiff)

        val inv1 = Invite("qr", "10.0.0.1", 7390, byteArrayOf(9))
        val inv2 = Invite("qr", "10.0.0.1", 7390, byteArrayOf(9))
        val invDiff = Invite("qr", "10.0.0.1", 7390, byteArrayOf(10))
        assertEquals(inv1, inv2)
        assertEquals(inv1.hashCode(), inv2.hashCode())
        assertNotEquals(inv1, invDiff)
    }
}
