// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.util.TypedValue
import android.view.View
import android.view.Window
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/** Convert dp to pixels for this context's display metrics. */
fun Context.dp(value: Int): Int = (value * resources.displayMetrics.density).roundToInt()

/**
 * Dark-friendly, XML-free styling for the GuardSync pairing screen.
 *
 * This UI owns no `res/values` color or layout files, so colors, spacing and widget factories
 * live here; `strings.xml` remains the only resource it reads. Every widget is a standard
 * Android View (no Compose, no XML layouts, no extra dependency).
 */
object GuardSyncTheme {

    /** Near-black app background. */
    const val BACKGROUND: Int = 0xFF101418.toInt()

    /** Slightly lighter card surface. */
    const val SURFACE: Int = 0xFF1B2229.toInt()

    /** Card outline. */
    const val BORDER: Int = 0xFF2C3742.toInt()

    /** Primary body text on dark surfaces. */
    const val TEXT_PRIMARY: Int = 0xFFECF1F5.toInt()

    /** Secondary / explanatory text. */
    const val TEXT_SECONDARY: Int = 0xFF9DAAB6.toInt()

    /** Accent for primary actions and positive status. */
    const val ACCENT: Int = 0xFF3DBE9A.toInt()

    /** Destructive actions and errors. */
    const val DANGER: Int = 0xFFE26D6D.toInt()

    /** QR module color: always maximum contrast so codes remain scannable. */
    const val QR_DARK: Int = Color.BLACK

    /** QR background / quiet zone color. */
    const val QR_LIGHT: Int = Color.WHITE

    /** Text on accent and danger buttons. */
    private const val ON_TINT: Int = 0xFF06110D.toInt()

    /**
     * Paint the window dark and clear the light status/navigation-bar icon flags.
     *
     * The manifest theme is a light Material theme; this makes the visible chrome match the
     * programmatic dark content without editing shared `themes.xml`.
     */
    @Suppress("DEPRECATION")
    fun applyToWindow(window: Window) {
        window.setBackgroundDrawable(ColorDrawable(BACKGROUND))
        window.statusBarColor = BACKGROUND
        window.navigationBarColor = BACKGROUND
        window.decorView.systemUiVisibility =
            window.decorView.systemUiVisibility and
                View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR.inv() and
                View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR.inv()
    }

    /**
     * Add system-bar insets to a root view's existing padding.
     *
     * Needed because target SDK 35 enforces edge-to-edge on Android 15 and this UI has no
     * AndroidX inset helper. Works on API 24 with the legacy inset API.
     */
    fun applySystemBarInsets(view: View) {
        val base = intArrayOf(view.paddingLeft, view.paddingTop, view.paddingRight, view.paddingBottom)
        // Insets are dispatched repeatedly (every system-bar change), so remember the last
        // values and only touch padding when they actually moved; setPadding triggers a layout.
        var lastTop = -1
        var lastBottom = -1
        view.setOnApplyWindowInsetsListener { v, insets ->
            val top: Int
            val bottom: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                top = bars.top
                bottom = bars.bottom
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                @Suppress("DEPRECATION")
                val legacy = insets.systemWindowInsets
                top = legacy.top
                bottom = legacy.bottom
            } else {
                @Suppress("DEPRECATION")
                top = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottom = insets.systemWindowInsetBottom
            }
            if (top != lastTop || bottom != lastBottom) {
                lastTop = top
                lastBottom = bottom
                v.setPadding(base[0], base[1] + top, base[2], base[3] + bottom)
            }
            insets
        }
    }

    /** Screen title. */
    fun title(context: Context, text: CharSequence): TextView =
        baseText(context, text, 26f, TEXT_PRIMARY).apply {
            setTypeface(typeface, Typeface.BOLD)
        }

    /** Screen subtitle. */
    fun subtitle(context: Context, text: CharSequence): TextView =
        baseText(context, text, 14f, TEXT_SECONDARY)

    /** Card heading. */
    fun sectionHeader(context: Context, text: CharSequence): TextView =
        baseText(context, text, 18f, TEXT_PRIMARY).apply {
            setTypeface(typeface, Typeface.BOLD)
        }

    /** Explanatory paragraph. */
    fun body(context: Context, text: CharSequence): TextView =
        baseText(context, text, 14f, TEXT_SECONDARY)

    /** Small field label. */
    fun label(context: Context, text: CharSequence): TextView =
        baseText(context, text, 12f, TEXT_SECONDARY).apply {
            letterSpacing = 0.01f
        }

    /** Field value. */
    fun value(context: Context, text: CharSequence): TextView =
        baseText(context, text, 14f, TEXT_PRIMARY)

    /** Monospace, selectable text for fingerprints, safety numbers and QR text. */
    fun mono(context: Context, text: CharSequence): TextView =
        baseText(context, text, 13f, TEXT_PRIMARY).apply {
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }

    /** Footer / legal-style note. */
    fun footnote(context: Context, text: CharSequence): TextView =
        baseText(context, text, 12f, TEXT_SECONDARY)

    /** A padded, rounded card container. */
    fun card(context: Context): LinearLayout = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        val pad = context.dp(16)
        setPadding(pad, pad, pad, pad)
        background = roundedRect(SURFACE, BORDER, context.dp(14))
    }

    /** A full-width action button. */
    fun button(
        context: Context,
        text: CharSequence,
        tint: Int = ACCENT,
        textColor: Int = ON_TINT,
    ): Button = Button(context).apply {
        this.text = text
        isAllCaps = false
        setTextColor(textColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        backgroundTintList = ColorStateList.valueOf(tint)
        minHeight = context.dp(48)
        setPadding(context.dp(16), context.dp(10), context.dp(16), context.dp(10))
        // Tapjacking: never act on a touch while another window obscures this button.
        filterTouchesWhenObscured = true
    }

    private fun baseText(
        context: Context,
        content: CharSequence,
        sizeSp: Float,
        color: Int,
    ): TextView = TextView(context).apply {
        text = content
        setTextColor(color)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp)
        setLineSpacing(0f, 1.15f)
        includeFontPadding = false
    }

    private fun roundedRect(fill: Int, stroke: Int, radiusPx: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = radiusPx.toFloat()
            setColor(fill)
            setStroke(1, stroke)
        }
}
