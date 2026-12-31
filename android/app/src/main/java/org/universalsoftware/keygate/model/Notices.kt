package org.universalsoftware.keygate.model

import org.json.JSONObject
import org.universalsoftware.keygate.Core

/** What a push leads to, once the app has looked for itself. All logic lives in `crates/keygate-app/src/notices.rs`. */
sealed interface Notice {
    data object None : Notice
    data class Waiting(val title: String, val detail: String, val secondsLeft: Int) : Notice
    data object Unknown : Notice
    data class Refused(val detail: String) : Notice
    data class Unlock(val secondsLeft: Int) : Notice

    fun toJson(): JSONObject = when (this) {
        None -> JSONObject().put("type", "none")
        Unknown -> JSONObject().put("type", "unknown")
        is Waiting -> JSONObject().put("type", "waiting").put("title", title).put("detail", detail)
            .put("secondsLeft", secondsLeft)
        is Refused -> JSONObject().put("type", "refused").put("detail", detail)
        is Unlock -> JSONObject().put("type", "unlock").put("secondsLeft", secondsLeft)
    }

    fun shownAfter(quiet: Boolean, up: Boolean): Boolean =
        Core.noticeShownAfter(toJson().toString(), quiet, up)

    fun outdates(title: String?): Boolean =
        Core.noticeOutdates(toJson().toString(), title)

    companion object {
        fun of(snapshot: Snapshot?): Notice {
            val raw = Core.noticeOf(snapshot?.toJson()?.toString() ?: "")
            val json = JSONObject(raw)
            return when (json.getString("type")) {
                "none" -> None
                "unknown" -> Unknown
                "waiting" -> Waiting(json.getString("title"), json.getString("detail"), json.getInt("secondsLeft"))
                "refused" -> Refused(json.getString("detail"))
                "unlock" -> Unlock(json.getInt("secondsLeft"))
                else -> Unknown
            }
        }
    }
}

/** The texts of a notification. `lockScreen`: the only words a locked phone may show. */
data class NoticeText(val title: String, val detail: String?, val lockScreen: String, val timeoutMs: Long) {
    companion object {
        fun of(notice: Notice, locked: Boolean): NoticeText? {
            val raw = Core.noticeText(notice.toJson().toString(), locked)
            if (raw.isEmpty()) return null
            val json = JSONObject(raw)
            return NoticeText(
                json.getString("title"),
                json.stringOrNull("detail"),
                json.getString("lockScreen"),
                json.getLong("timeoutMs"),
            )
        }
    }
}
