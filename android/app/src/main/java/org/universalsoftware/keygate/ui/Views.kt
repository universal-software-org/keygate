package org.universalsoftware.keygate.ui

import android.annotation.SuppressLint
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.StateListDrawable
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ImageSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.universalsoftware.keygate.R
import org.universalsoftware.keygate.model.Tone
import java.util.Locale

fun View.dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

private fun View.color(id: Int): Int = context.getColor(id)

/** A rounded shape, with a ring around it while it has the keyboard's focus. */
private fun View.shape(fill: Int, radius: Int, border: Int? = null): Drawable {
    fun rounded(width: Int, stroke: Int?) = GradientDrawable().apply {
        setColor(color(fill))
        cornerRadius = dp(radius).toFloat()
        if (stroke != null) setStroke(dp(width), color(stroke))
    }
    return StateListDrawable().apply {
        addState(intArrayOf(android.R.attr.state_focused), rounded(3, R.color.ink))
        addState(intArrayOf(), rounded(1, border))
    }
}

private fun View.touchable(fill: Int, radius: Int, border: Int?): Drawable {
    val mask = GradientDrawable().apply { cornerRadius = dp(radius).toFloat() }.also { it.setColor(-1) }
    val ripple = ColorStateList.valueOf(color(R.color.ink) and 0x00FFFFFF or 0x33000000)
    return RippleDrawable(ripple, shape(fill, radius, border), mask)
}

/** A column of a screen's parts, in the sizes and spacing of the design. */
open class Column(context: Context) : LinearLayout(context) {
    init {
        orientation = VERTICAL
    }

    fun <T : View> place(view: T, top: Int, height: Int = LayoutParams.WRAP_CONTENT): T {
        addView(view, LayoutParams(LayoutParams.MATCH_PARENT, height).apply { topMargin = dp(top) })
        return view
    }

    private fun label(text: CharSequence, sp: Float, ink: Int, weight: Int) = TextView(context).apply {
        this.text = text
        setTextColor(color(ink))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sp)
        typeface = Typeface.create(Typeface.DEFAULT, weight, false)
        // A name or a command cannot turn a line around.
        textDirection = TEXT_DIRECTION_LTR
    }

    fun text(text: CharSequence, top: Int = 8, sp: Float = 14f, ink: Int = R.color.ink, weight: Int = 400) =
        place(label(text, sp, ink, weight), top)

    fun dim(text: CharSequence, top: Int = 8, sp: Float = 14f) = text(text, top, sp, R.color.dim)

    fun title(text: String, top: Int = 0) =
        text(text, top, 26f, weight = 600).apply { isAccessibilityHeading = true }

    fun heading(text: String) = text(text, 24, weight = 600).apply { isAccessibilityHeading = true }

    /** Small uppercase section label in Precision Instrument style. */
    fun kicker(text: String, top: Int = 0) = place(
        label(text.uppercase(Locale.US), 11f, R.color.dim, 600).apply {
            letterSpacing = 0.05f
        },
        top,
    )

    /** Status pill with optional leading dot, 999dp radius, tabular numerals. */
    fun statusPill(
        text: String,
        fgColor: Int,
        bgColor: Int,
        dot: Boolean = true,
        top: Int = 0,
    ): View {
        val pill = statusPillView(context, text, fgColor, bgColor, dot)
        addView(pill, LayoutParams(LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT).apply { topMargin = dp(top) })
        return pill
    }

    /** A Precision Instrument surface card: 10dp radius on card fill with a 1dp border. */
    fun surfaceCard(top: Int = 12, border: Int = R.color.line, fill: Column.() -> Unit): Column {
        val card = Column(context)
        card.background = card.shape(R.color.card, 10, border)
        card.setPadding(dp(14), dp(12), dp(14), dp(12))
        card.fill()
        return place(card, top)
    }

    /** Aligned two-column dl-style metadata row. */
    fun metaRow(label: String, value: CharSequence, mono: Boolean = false, top: Int = 0): LinearLayout {
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL
            gravity = Gravity.TOP
        }
        val keyView = TextView(context).apply {
            this.text = label
            setTextColor(color(R.color.dim))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = Typeface.create(Typeface.DEFAULT, 500, false)
            textDirection = TEXT_DIRECTION_LTR
        }
        val valueView = TextView(context).apply {
            this.text = value
            setTextColor(color(R.color.ink))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, if (mono) 12f else 13f)
            typeface = if (mono) Typeface.MONOSPACE else Typeface.create(Typeface.DEFAULT, 500, false)
            fontFeatureSettings = "tnum"
            textDirection = TEXT_DIRECTION_LTR
        }
        row.addView(keyView, LayoutParams(dp(76), LayoutParams.WRAP_CONTENT).apply { rightMargin = dp(10) })
        row.addView(valueView, LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f))
        return place(row, top)
    }

    /** Text that TalkBack reads out when it appears. */
    fun status(text: CharSequence, top: Int = 8, ink: Int = R.color.ink) =
        text(text, top, ink = ink).apply { accessibilityLiveRegion = ACCESSIBILITY_LIVE_REGION_POLITE }

    fun mark() = place(ImageView(context), 0, dp(56)).apply {
        setImageResource(R.drawable.ic_mark)
        scaleType = ImageView.ScaleType.FIT_START
        // The picture has room around it; its edge lines up with the text.
        translationX = -dp(7).toFloat()
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    /** A filled part: the red box, the command, a note. */
    fun box(fill: Int, top: Int = 12, radius: Int = 5, border: Int? = null, fill_: Column.() -> Unit): Column {
        val box = Column(context)
        box.background = box.shape(fill, radius, border)
        box.setPadding(dp(11), dp(9), dp(11), dp(11))
        box.fill_()
        return place(box, top)
    }

    /** A card that opens something. */
    fun tile(enabled: Boolean, click: () -> Unit, fill: Column.() -> Unit): Column {
        val tile = Tile(context)
        tile.background = tile.touchable(R.color.card, 10, R.color.edge)
        tile.setPadding(dp(15), dp(13), dp(15), dp(13))
        tile.minimumHeight = dp(52)
        tile.isEnabled = enabled
        tile.isFocusable = true
        tile.alpha = if (enabled) 1f else 0.5f
        tile.filterTouchesWhenObscured = true
        tile.fill()
        tile.setOnClickListener { click() }
        return place(tile, 10)
    }

    fun button(
        text: String,
        tone: Tone = Tone.PLAIN,
        finger: Boolean = false,
        enabled: Boolean = true,
        top: Int = 9,
        click: () -> Unit,
    ): Button = place(pill(context, text, tone, finger, enabled, click), top)

    /** Buttons two by two; one below the other where their words do not fit. */
    fun beside(buttons: List<Button>) {
        val row = SideBySide(context)
        buttons.forEach(row::addView)
        place(row, 9)
    }
}

private class Tile(context: Context) : Column(context) {
    override fun getAccessibilityClassName(): CharSequence = Button::class.java.name
}

fun statusPillView(
    context: Context,
    text: String,
    fgColor: Int,
    bgColor: Int,
    dot: Boolean = true,
): LinearLayout = LinearLayout(context).apply {
    orientation = LinearLayout.HORIZONTAL
    gravity = Gravity.CENTER_VERTICAL
    background = GradientDrawable().apply {
        setColor(context.getColor(bgColor))
        cornerRadius = dp(999).toFloat()
    }
    setPadding(dp(10), dp(3), dp(10), dp(3))
    if (dot) {
        val dotView = View(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(context.getColor(fgColor))
            }
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        addView(dotView, LinearLayout.LayoutParams(dp(6), dp(6)).apply { rightMargin = dp(6) })
    }
    val label = TextView(context).apply {
        this.text = text
        setTextColor(context.getColor(fgColor))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        typeface = Typeface.create(Typeface.DEFAULT, 600, false)
        fontFeatureSettings = "tnum"
        textDirection = View.TEXT_DIRECTION_LTR
    }
    addView(label)
}

fun pill(
    context: Context,
    text: String,
    tone: Tone,
    finger: Boolean,
    enabled: Boolean,
    click: () -> Unit,
) = Button(context).apply {
    val ink = context.getColor(
        when (tone) {
            Tone.MAIN -> R.color.on
            Tone.SECOND -> R.color.ac
            Tone.PLAIN -> R.color.ink
        },
    )
    background = when (tone) {
        Tone.MAIN -> touchable(R.color.ac, 12, null)
        Tone.SECOND -> touchable(R.color.acs, 12, null)
        Tone.PLAIN -> touchable(R.color.bg, 12, R.color.edge)
    }
    stateListAnimator = null
    isAllCaps = false
    setTextColor(ink)
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
    typeface = Typeface.create(Typeface.DEFAULT, 500, false)
    minHeight = dp(52)
    minimumHeight = dp(52)
    setPadding(dp(16), dp(10), dp(16), dp(10))
    this.text = if (finger) withFinger(context, text, ink, textSize.toInt() * 4 / 3) else text
    // The picture is not a word to read out.
    contentDescription = text
    usable(enabled)
    // A tap through another app's window does not count.
    filterTouchesWhenObscured = true
    setOnClickListener { click() }
}

fun Button.usable(yes: Boolean) {
    isEnabled = yes
    alpha = if (yes) 1f else 0.5f
}

private fun withFinger(context: Context, text: String, ink: Int, size: Int): CharSequence {
    val icon = context.getDrawable(R.drawable.ic_finger)!!.mutate()
    icon.setTint(ink)
    icon.setBounds(0, 0, size, size)
    return SpannableString("\uFFFC\u00A0\u00A0$text").apply {
        setSpan(ImageSpan(icon, ImageSpan.ALIGN_CENTER), 0, 1, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
}

/** Two buttons of the same size in a line, or one below the other if one of them would have to break its words. */
class SideBySide(context: Context) : ViewGroup(context) {
    private var stacked = false

    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val width = MeasureSpec.getSize(widthSpec)
        val gap = dp(9)
        val half = (width - gap) / 2
        val children = List(childCount) { getChildAt(it) }
        val any = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
        children.forEach { it.measure(any, any) }
        stacked = children.size > 1 && children.any { it.measuredWidth > half }
        val each = if (stacked || children.size < 2) width else half
        val exact = MeasureSpec.makeMeasureSpec(each, MeasureSpec.EXACTLY)
        children.forEach { it.measure(exact, any) }
        val height = if (stacked) {
            children.sumOf { it.measuredHeight } + gap * (children.size - 1)
        } else {
            val tallest = children.maxOf { it.measuredHeight }
            val same = MeasureSpec.makeMeasureSpec(tallest, MeasureSpec.EXACTLY)
            children.forEach { it.measure(exact, same) }
            tallest
        }
        setMeasuredDimension(width, height)
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        var x = 0
        var y = 0
        for (i in 0 until childCount) {
            val child = getChildAt(i)
            child.layout(x, y, x + child.measuredWidth, y + child.measuredHeight)
            if (stacked) y += child.measuredHeight + dp(9) else x += child.measuredWidth + dp(9)
        }
    }
}

/**
 * A screen: a bar at the top, the text under it, which scrolls, and the buttons at the bottom. Held sideways, the buttons
 * are at the right of the text. `moved` is told when the buttons are somewhere else than before, `atEnd` when the end of
 * the text is on the screen.
 */
@SuppressLint("ViewConstructor") // Only made in code.
class Page(
    context: Context,
    private val bar: View,
    body: View,
    foot: View,
    private val moved: () -> Unit,
    private val atEnd: () -> Unit,
) : ViewGroup(context) {
    // Room at the right for the scroll bar, which would lie over the ends of the lines.
    val text = ScrollView(context).apply {
        addView(body)
        setPadding(0, 0, dp(BAR), 0)
        scrollBarStyle = SCROLLBARS_OUTSIDE_OVERLAY
        // It takes the focus so that arrow keys scroll it, and Android would then shade all of it.
        defaultFocusHighlightEnabled = false
    }
    private val buttons = ScrollView(context).apply {
        addView(foot)
        defaultFocusHighlightEnabled = false
    }
    private var place = listOf<Int>()

    init {
        addView(bar)
        addView(text)
        addView(buttons)
        clipToPadding = true
        text.setOnScrollChangeListener { _, _, _, _, _ -> lookForEnd() }
    }

    private fun lookForEnd() {
        if (!text.canScrollVertically(1)) atEnd()
    }

    private fun sideways(width: Int, height: Int) = width > height

    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val width = MeasureSpec.getSize(widthSpec)
        val height = MeasureSpec.getSize(heightSpec)
        val inside = width - paddingLeft - paddingRight - 2 * dp(SIDE)
        val tall = height - paddingTop - paddingBottom - dp(TOP) - dp(BOTTOM)
        val sideways = sideways(width, height)
        val gap = dp(SIDE)
        val right = if (sideways) (inside - gap) * 45 / 100 else inside
        val left = if (sideways) inside - gap - right else inside
        fun exactly(size: Int) = MeasureSpec.makeMeasureSpec(size.coerceAtLeast(0), MeasureSpec.EXACTLY)
        fun atMost(size: Int) = MeasureSpec.makeMeasureSpec(size.coerceAtLeast(0), MeasureSpec.AT_MOST)
        bar.measure(exactly(left), atMost(tall))
        // Upright the text keeps a third of the screen, however many the buttons are.
        buttons.measure(exactly(right), atMost(if (sideways) tall else tall * 2 / 3))
        val under = if (sideways) 0 else buttons.measuredHeight
        text.measure(exactly(left + dp(BAR)), exactly(tall - bar.measuredHeight - under))
        setMeasuredDimension(width, height)
    }

    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val x = paddingLeft + dp(SIDE)
        val y = paddingTop + dp(TOP)
        val end = b - t - paddingBottom - dp(BOTTOM)
        bar.layout(x, y, x + bar.measuredWidth, y + bar.measuredHeight)
        val under = y + bar.measuredHeight
        text.layout(x, under, x + text.measuredWidth, under + text.measuredHeight)
        val at = if (sideways(r - l, b - t)) x + bar.measuredWidth + dp(SIDE) else x
        val top = end - buttons.measuredHeight
        buttons.layout(at, top, at + buttons.measuredWidth, end)
        val now = listOf(at, top, buttons.measuredWidth, end)
        if (now != place) {
            place = now
            moved()
        }
        // Not in the middle of a layout.
        post { if (isAttachedToWindow) lookForEnd() }
    }

    private companion object {
        const val SIDE = 18
        const val TOP = 14
        const val BOTTOM = 16
        const val BAR = 8
    }
}

/**
 * Pinned brand header: rounded-square badge + Keygate + right-side pills or About/Settings action,
 * separated from body content by a 1dp hairline divider.
 */
fun bar(
    context: Context,
    countdown: String?,
    onAbout: (() -> Unit)? = null,
    aboutLabel: String = "About",
    hostBadge: Pair<String, Boolean>? = null,
): Pair<View, TextView> {
    val wrapper = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(0, 0, 0, dp(16))
    }
    val row = LinearLayout(context).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, 0, 0, dp(12))
    }
    val mark = ImageView(context).apply {
        setImageResource(R.drawable.ic_mark)
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }
    row.addView(mark, LinearLayout.LayoutParams(row.dp(24), row.dp(24)).apply { rightMargin = row.dp(9) })
    val brand = TextView(context).apply {
        text = "Keygate"
        setTextColor(context.getColor(R.color.ink))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        typeface = Typeface.create(Typeface.DEFAULT, 600, false)
        fontFeatureSettings = "tnum"
    }
    row.addView(brand, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
    val time = TextView(context).apply {
        text = countdown.orEmpty()
        setTextColor(context.getColor(R.color.dim))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        typeface = Typeface.create(Typeface.DEFAULT, 600, false)
        fontFeatureSettings = "tnum"
        background = GradientDrawable().apply {
            setColor(context.getColor(R.color.soft))
            cornerRadius = row.dp(999).toFloat()
        }
        setPadding(row.dp(10), row.dp(3), row.dp(10), row.dp(3))
        visibility = if (countdown.isNullOrEmpty()) View.GONE else View.VISIBLE
    }
    if (hostBadge != null) {
        val (label, known) = hostBadge
        val fg = if (known) R.color.good else R.color.warn
        val bg = if (known) R.color.goodbg else R.color.warnbg
        val pill = statusPillView(context, label, fg, bg, dot = true)
        row.addView(pill, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            rightMargin = if (countdown.isNullOrEmpty()) 0 else row.dp(6)
        })
    }
    if (onAbout != null && countdown == null && hostBadge == null) {
        val about = TextView(context).apply {
            text = aboutLabel
            setTextColor(context.getColor(R.color.dim))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = Typeface.create(Typeface.DEFAULT, 500, false)
            setPadding(row.dp(12), row.dp(10), row.dp(4), row.dp(10))
            minHeight = row.dp(44)
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            contentDescription = if (aboutLabel == "Settings") "Settings and About Keygate" else "About Keygate"
            setOnClickListener { onAbout() }
        }
        row.addView(about)
    } else {
        row.addView(time)
    }
    wrapper.addView(row, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
    val divider = View(context).apply {
        setBackgroundColor(context.getColor(R.color.line))
    }
    wrapper.addView(divider, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, wrapper.dp(1).coerceAtLeast(1)))
    return wrapper to time
}
