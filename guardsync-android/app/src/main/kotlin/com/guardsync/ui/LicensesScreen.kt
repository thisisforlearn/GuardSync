// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import android.app.Activity
import android.app.Dialog
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import com.guardsync.R
import java.util.concurrent.RejectedExecutionException
import kotlin.math.roundToInt

/**
 * About & licenses dialogs for the GuardSync pairing screen.
 *
 * Shows the app name and version, the author, the project profiles and the licenses of
 * everything bundled in the APK. License texts are read from `assets/licenses/` on
 * [BackgroundWork]'s worker thread - never on the UI thread - with a progress indicator, and
 * are rendered only while their dialog is still showing. Nothing is logged; a failed read
 * becomes a generic on-screen message.
 */
class LicensesScreen(
    private val activity: Activity,
    private val background: BackgroundWork,
) {

    private var aboutDialog: Dialog? = null
    private var licenseDialog: Dialog? = null

    /** Invalidates results from a closed About dialog; only the current token is rendered. */
    private var aboutToken = 0

    /** Invalidates results from a closed license dialog; only the current token is rendered. */
    private var licenseToken = 0

    /** Open the About dialog, replacing any dialog this screen already owns. */
    fun showAbout() {
        dismiss()
        val dialog = Dialog(activity)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setCanceledOnTouchOutside(true)
        val token = ++aboutToken

        val panel = panel()
        panel.addView(GuardSyncTheme.sectionHeader(activity, activity.getString(R.string.about_title)))
        val version = GuardSyncTheme.value(
            activity,
            activity.getString(R.string.about_version_loading),
        )
        panel.addView(version, wrap(4))

        panel.addView(
            GuardSyncTheme.label(activity, activity.getString(R.string.about_author_label)),
            wrap(16),
        )
        panel.addView(
            GuardSyncTheme.value(activity, activity.getString(R.string.about_author_value)),
            wrap(2),
        )

        panel.addView(
            GuardSyncTheme.label(activity, activity.getString(R.string.about_links_title)),
            wrap(16),
        )
        addLink(panel, R.string.about_link_github)
        addLink(panel, R.string.about_link_gitlab)
        addLink(panel, R.string.about_link_huggingface)
        panel.addView(
            GuardSyncTheme.footnote(activity, activity.getString(R.string.about_links_hint)),
            wrap(6),
        )

        panel.addView(
            GuardSyncTheme.sectionHeader(
                activity,
                activity.getString(R.string.about_licenses_title),
            ),
            wrap(20),
        )
        panel.addView(
            GuardSyncTheme.body(activity, activity.getString(R.string.about_licenses_explainer)),
            wrap(4),
        )
        panel.addView(
            GuardSyncTheme.button(
                activity,
                activity.getString(R.string.about_license_guardsync),
                tint = GuardSyncTheme.SURFACE,
                textColor = GuardSyncTheme.TEXT_PRIMARY,
            ).apply {
                setOnClickListener { showLicense(R.string.about_license_guardsync, GPL_ASSET) }
            },
            wrap(10),
        )
        panel.addView(
            GuardSyncTheme.button(
                activity,
                activity.getString(R.string.about_license_zxing),
                tint = GuardSyncTheme.SURFACE,
                textColor = GuardSyncTheme.TEXT_PRIMARY,
            ).apply {
                setOnClickListener { showLicense(R.string.about_license_zxing, ZXING_ASSET) }
            },
            wrap(8),
        )

        panel.addView(
            GuardSyncTheme.footnote(activity, activity.getString(R.string.about_copyright)),
            wrap(20),
        )
        panel.addView(
            GuardSyncTheme.button(activity, activity.getString(R.string.about_close)).apply {
                setOnClickListener { dialog.dismiss() }
            },
            wrap(20),
        )

        val content = ScrollView(activity).apply {
            isFillViewport = true
            addView(
                panel,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
        }

        dialog.setContentView(content)
        dialog.setOnDismissListener {
            if (aboutDialog === dialog) aboutDialog = null
            if (aboutToken == token) aboutToken++
        }
        aboutDialog = dialog
        dialog.show()
        sizeWindow(dialog, fixedHeight = false)
        loadVersion(token, version)
    }

    /** Close any About/license dialog this screen owns; pending asset reads are ignored. */
    fun dismiss() {
        aboutToken++
        licenseToken++
        aboutDialog?.dismiss()
        aboutDialog = null
        licenseDialog?.dismiss()
        licenseDialog = null
    }

    // ---------- license text ----------

    private fun showLicense(titleRes: Int, assetPath: String) {
        licenseDialog?.dismiss()
        licenseDialog = null
        val dialog = Dialog(activity)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setCanceledOnTouchOutside(true)
        val token = ++licenseToken

        val panel = panel()
        panel.addView(GuardSyncTheme.sectionHeader(activity, activity.getString(titleRes)))

        val progress = ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            indeterminateTintList = ColorStateList.valueOf(GuardSyncTheme.ACCENT)
        }
        panel.addView(progress, wrap(12))
        val loading = GuardSyncTheme.body(
            activity,
            activity.getString(R.string.about_license_loading),
        )
        panel.addView(loading, wrap(8))

        val licenseText = GuardSyncTheme.mono(activity, "").apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        }
        val scroll = ScrollView(activity).apply {
            visibility = View.GONE
            addView(
                licenseText,
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
        }
        // Weight 1: the text takes the remaining height of the fixed-size dialog and scrolls.
        panel.addView(
            scroll,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            ),
        )

        panel.addView(
            GuardSyncTheme.button(
                activity,
                activity.getString(R.string.about_close),
                tint = GuardSyncTheme.SURFACE,
                textColor = GuardSyncTheme.TEXT_PRIMARY,
            ).apply { setOnClickListener { dialog.dismiss() } },
            wrap(16),
        )

        dialog.setContentView(panel)
        dialog.setOnDismissListener {
            if (licenseDialog === dialog) licenseDialog = null
            if (licenseToken == token) licenseToken++
        }
        licenseDialog = dialog
        dialog.show()
        sizeWindow(dialog, fixedHeight = true)
        loadAsset(assetPath, token) { text ->
            progress.visibility = View.GONE
            loading.visibility = View.GONE
            scroll.visibility = View.VISIBLE
            if (text != null) {
                licenseText.text = text
            } else {
                licenseText.setText(R.string.about_license_unavailable)
            }
        }
    }

    /** Read [assetPath] on the worker thread; [onLoaded] gets null if the read failed. */
    private fun loadAsset(assetPath: String, token: Int, onLoaded: (String?) -> Unit) {
        try {
            background.execute {
                val text = runCatching {
                    activity.assets.open(assetPath)
                        .bufferedReader(Charsets.UTF_8)
                        .use { it.readText() }
                }.getOrNull()
                background.postToMain {
                    if (token == licenseToken) onLoaded(text)
                }
            }
        } catch (e: RejectedExecutionException) {
            // The screen is shutting down; its dialogs close with it.
        }
    }

    // ---------- version ----------

    /** Read the version on the worker thread; the TextView is touched only on the main thread. */
    private fun loadVersion(token: Int, target: TextView) {
        try {
            background.execute {
                val label = appVersionLabel()
                background.postToMain {
                    if (token == aboutToken) target.text = label
                }
            }
        } catch (e: RejectedExecutionException) {
            // The screen is shutting down; the loading placeholder stays.
        }
    }

    @Suppress("DEPRECATION")
    private fun appVersionLabel(): String = try {
        val info = activity.packageManager.getPackageInfo(activity.packageName, 0)
        val name = info.versionName ?: activity.getString(R.string.status_version_unknown)
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            info.versionCode.toLong()
        }
        activity.getString(R.string.about_version_value, name, code)
    } catch (e: PackageManager.NameNotFoundException) {
        activity.getString(R.string.status_version_unknown)
    }

    // ---------- view helpers ----------

    private fun addLink(panel: LinearLayout, textRes: Int) {
        // GuardSyncTheme.mono is selectable, so the URL can be copied.
        panel.addView(GuardSyncTheme.mono(activity, activity.getString(textRes)), wrap(6))
    }

    private fun panel(): LinearLayout = LinearLayout(activity).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(activity.dp(20), activity.dp(20), activity.dp(20), activity.dp(20))
        background = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = activity.dp(14).toFloat()
            setColor(GuardSyncTheme.SURFACE)
            setStroke(1, GuardSyncTheme.BORDER)
        }
    }

    private fun wrap(topMarginDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = activity.dp(topMarginDp)
        }

    /** Dark, rounded window on screen; the license dialog gets a fixed reading height. */
    private fun sizeWindow(dialog: Dialog, fixedHeight: Boolean) {
        val window = dialog.window ?: return
        // FLAG_SECURE is per window; a dialog does not inherit the activity's flag.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        val metrics = activity.resources.displayMetrics
        val width = (metrics.widthPixels - activity.dp(32)).coerceAtLeast(activity.dp(240))
        val height = if (fixedHeight) {
            (metrics.heightPixels * 0.85f).roundToInt()
        } else {
            ViewGroup.LayoutParams.WRAP_CONTENT
        }
        window.setLayout(width, height)
    }

    private companion object {
        /** Bundled in `assets/licenses/`; never read from the APK on the UI thread. */
        const val GPL_ASSET = "licenses/GPL-3.0.txt"
        const val ZXING_ASSET = "licenses/ZXing-Apache-2.0.txt"
    }
}
