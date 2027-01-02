package org.universalsoftware.keygate

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import kotlin.math.pow

/** Every pair of colours that the screens put together, light and dark: text 4.5:1, borders and focus 3:1. */
class ContrastTest {
    private fun colors(folder: String): Map<String, Int> =
        Regex("""<color name="(\w+)">#([0-9A-Fa-f]{6})</color>""")
            .findAll(File("src/main/res/$folder/colors.xml").readText())
            .associate { it.groupValues[1] to it.groupValues[2].toInt(16) }

    private fun light(rgb: Int): Double {
        val parts = listOf(rgb shr 16, rgb shr 8, rgb).map {
            val c = (it and 255) / 255.0
            if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]
    }

    private fun ratio(a: Int, b: Int): Double {
        val (high, low) = listOf(light(a), light(b)).sortedDescending()
        return (high + 0.05) / (low + 0.05)
    }

    private val text = listOf(
        "ink" to "bg", "ink" to "card", "ink" to "soft", "ink" to "acs", "ink" to "warnbg",
        "dim" to "bg", "dim" to "card", "dim" to "soft", "warn" to "warnbg", "on" to "ac",
        "good" to "goodbg", "caution" to "cautionbg", "ac" to "bg", "ac" to "card", "ac" to "acs",
    )
    private val borders = listOf("edge" to "bg", "edge" to "card", "ac" to "bg", "ac" to "card", "ink" to "bg")

    @Test
    fun everyPairOfColoursCanBeRead() {
        for (folder in listOf("values", "values-night")) {
            val colors = colors(folder)
            for ((pairs, least) in listOf(text to 4.5, borders to 3.0)) {
                for ((front, back) in pairs) {
                    val ratio = ratio(colors.getValue(front), colors.getValue(back))
                    println("$folder $front on $back: %.2f".format(ratio))
                    assertTrue("$folder: $front on $back is %.2f".format(ratio), ratio >= least)
                }
            }
        }
    }
}
