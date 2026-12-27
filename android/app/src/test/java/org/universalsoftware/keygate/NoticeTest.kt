package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import org.universalsoftware.keygate.model.*

/** Which notification a push leads to, and what it says where. */
class NoticeTest {
    private fun push(pc: FakePc) = onPush(pc, PAIRED)

    @Test
    fun aWaitingRequestIsNamedOnlyWhenUnlocked() {
        val pc = FakePc().apply { next = snapshot(request(seconds = 40)) }
        val notice = push(pc)
        assertEquals(Notice.Waiting("Login to github.com?", "Key github · tap to decide", 40), notice)
        val unlocked = NoticeText.of(notice, locked = false)!!
        assertEquals("Login to github.com?", unlocked.title)
        assertEquals("Key github · tap to decide", unlocked.detail)
        assertEquals("A request is waiting", unlocked.lockScreen)
        assertEquals(40_000L, unlocked.timeoutMs)
        val locked = NoticeText.of(notice, locked = true)!!
        assertNull(locked.detail)
        for (text in listOf(locked.title, locked.lockScreen, unlocked.lockScreen)) {
            assertFalse(text, text.contains("github"))
        }
    }

    @Test
    fun aPushWithNothingWaitingShowsNothing() {
        val pc = FakePc()
        assertEquals(Notice.None, push(pc))
        assertNull(NoticeText.of(Notice.None, locked = false))
        assertEquals(Notice.None, onPush(pc, null))
        assertEquals("an unpaired phone asks nobody", 1, pc.fetches)
    }

    @Test
    fun aFetchThatFailsSaysSomethingIsWaitingAndNoMore() {
        val pc = FakePc().apply { trouble = Trouble.UNREACHABLE }
        val text = NoticeText.of(push(pc), locked = false)!!
        assertEquals("Something is waiting on your PC", text.title)
        assertNull(text.detail)
        assertTrue("it does not stay", text.timeoutMs <= 100_000)
    }

    @Test
    fun aFreshRefusalIsToldAndAnOldOneIsNot() {
        val pc = FakePc().apply { next = snapshot(refused = Refusal("github", true, 2)) }
        val notice = push(pc)
        assertTrue(notice is Notice.Refused)
        assertNull(NoticeText.of(notice, locked = true)!!.detail)
        assertFalse(NoticeText.of(notice, locked = false)!!.lockScreen.contains("github"))
        pc.next = snapshot(refused = Refusal("github", true, 600))
        assertEquals(Notice.None, push(pc))
    }

    @Test
    fun aRequestThatFailedTheCheckIsNotNamed() {
        val pc = FakePc().apply { next = snapshot(request(invalid = "bad")) }
        assertEquals("A request that did not pass the check", (push(pc) as Notice.Waiting).detail)
    }

    @Test
    fun aWaitForTheUnlockSaysOnlyThatAlsoOnALockedPhone() {
        val pc = FakePc().apply { next = snapshot(unlocked = null, unlockAsked = 90) }
        val notice = push(pc)
        assertEquals(Notice.Unlock(90), notice)
        for (locked in listOf(true, false)) {
            val text = NoticeText.of(notice, locked)!!
            assertEquals("Unlock Keygate on the PC", text.title)
            assertEquals("Unlock Keygate on the PC", text.lockScreen)
            assertNull(text.detail)
            assertEquals(90_000L, text.timeoutMs)
        }
    }

    @Test
    fun aRequestComesBeforeTheUnlockAndTheUnlockBeforeARefusal() {
        val refused = Refusal("github", true, 2)
        assertTrue(Notice.of(snapshot(request(), unlockAsked = 90)) is Notice.Waiting)
        assertTrue(Notice.of(snapshot(refused = refused, unlockAsked = 90)) is Notice.Unlock)
        assertTrue(Notice.of(snapshot(refused = refused, unlockAsked = 0)) is Notice.Refused)
    }

    @Test
    fun aQuietPushOnlyChangesANotificationThatIsUp() {
        val waiting = Notice.Waiting("Login to github.com?", "Key github · tap to decide", 40)
        for (notice in listOf(waiting, Notice.Unlock(9), Notice.Unknown, Notice.None)) {
            assertTrue("an urgent push always says what it found", notice.shownAfter(quiet = false, up = false))
            assertFalse("nothing comes back", notice.shownAfter(quiet = true, up = false))
        }
        assertTrue(waiting.shownAfter(quiet = true, up = true))
        assertTrue("it goes", Notice.None.shownAfter(quiet = true, up = true))
        assertFalse("a fetch that failed says nothing new", Notice.Unknown.shownAfter(quiet = true, up = true))
    }

    @Test
    fun aNotificationThatIsNoLongerTrueIsOutdated() {
        val waiting = Notice.Waiting("Login to github.com?", "Key github · tap to decide", 40)
        assertTrue(Notice.None.outdates("A request is waiting"))
        assertTrue(waiting.outdates("Unlock Keygate on the PC"))
        assertFalse(Notice.Unlock(9).outdates("Unlock Keygate on the PC"))
        assertFalse(waiting.outdates("A request is waiting"))
        assertFalse(waiting.outdates(null))
    }

    @Test
    fun severalRequestsAreCountedAndEachIsNamed() {
        val notice = Notice.of(snapshot(request(seconds = 20), request(id = 2, seconds = 90))) as Notice.Waiting
        assertEquals("2 requests wait", notice.title)
        assertEquals("github.com · key github\ngithub.com · key github", notice.detail)
        assertEquals(90, notice.secondsLeft)
        assertEquals("A request is waiting", NoticeText.of(notice, locked = true)!!.title)
    }

    @Test
    fun aServerThatIsNotKnownForTheKeyIsNotNamedAsOne() {
        val notice = Notice.of(snapshot(request(server = null, window = null))) as Notice.Waiting
        assertEquals("A request is waiting", notice.title)
        assertEquals("Not a server this phone knows for key github · tap to decide", notice.detail)
    }

    @Test
    fun aNotificationCannotBeGivenMoreLinesByAName() {
        val asked = request().copy(server = "git\nhub\u202e.com", key = "a\nb")
        val notice = Notice.of(snapshot(asked)) as Notice.Waiting
        assertEquals("Login to git hub.com?", notice.title)
        assertEquals("Key a b · tap to decide", notice.detail)
    }
}
