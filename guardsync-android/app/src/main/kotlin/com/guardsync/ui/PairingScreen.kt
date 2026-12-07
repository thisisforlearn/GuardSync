// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync.ui

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.text.InputType
import android.text.TextUtils
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import com.guardsync.R
import com.guardsync.keystore.AndroidKeystore
import com.guardsync.keystore.GSK1
import com.guardsync.keystore.HardwareStatus
import com.guardsync.keystore.SecretStore
import com.guardsync.qr.CameraQrScanner
import com.guardsync.qr.QrDecoderZxing
import com.guardsync.qr.QrPairing
import com.guardsync.qr.QrPairingException
import com.guardsync.qr.QrPairingPayload
import com.guardsync.qr.toBitmap
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.RejectedExecutionException

/**
 * Single-screen GuardSync pairing UI, built from standard Android Views only.
 *
 * # What it does
 *  - Reports Android Keystore wrapping-key residency, whether `pairing_secret` is stored, and
 *    the installed app version.
 *  - Seals a pairing QR ([QrPairing]) with a user-typed passphrase and lets the QR text be
 *    copied. The same passphrase opens the QR on the other device.
 *  - Scans a pairing QR with [CameraQrScanner] + [QrDecoderZxing], opens it with the passphrase,
 *    and asks for confirmation after showing the peer name/id and peer fingerprint.
 *  - Creates or deletes the 128-character `pairing_secret` through [SecretStore] and shows only
 *    a SHA-512 fingerprint.
 *
 * # Secret handling
 * The passphrase is read from the field as a wipeable [CharArray] copy, used on the background
 * executor, and wiped in a `finally` block; the field is cleared by Done and [destroy] and is
 * never written to saved instance state (no autofill, no suggestions). The 128-character secret
 * is a short-lived [ByteArray] on the background executor, stored only through [SecretStore]
 * and wiped after use; only its SHA-512 fingerprint is displayed.
 *
 * # Honest scope
 * The 32-byte values placed in the pairing payload are random public identifiers, not signed
 * keys; nothing here signs. The peer fingerprint combines the scanned identity with this
 * device's identity, but a one-way QR cannot detect a man-in-the-middle without a response
 * step, so it is a hint, not a verified match. A confirmed scan is a session acknowledgement
 * only; no peer is persisted.
 */
class PairingScreen(
    private val activity: Activity,
    private val host: Host,
) {

    /** Activity-level operations this screen cannot perform alone. */
    interface Host {

        /** Ask the Activity to call `requestPermissions` for [Manifest.permission.CAMERA]. */
        fun requestCameraPermission()

        /** Open this app's system settings page (used after a camera denial). */
        fun openAppSettings()
    }

    /** Outcome of the CAMERA permission request; a cancelled dialog is not a denial. */
    enum class CameraPermissionResult { GRANTED, DENIED, CANCELLED }

    /**
     * Persisted permission-request state. [DENIED] is only ever set from a real
     * [CameraPermissionResult.DENIED] callback: "no rationale" is also true before the first
     * answer, so it must never be used to infer a final denial.
     */
    private enum class PermissionState { IDLE, REQUESTING, DENIED }

    private val background = BackgroundWork { error ->
        // M5: runs on whichever thread failed; hop to the UI and stop the scanner properly so
        // the camera and its thread are released instead of being forgotten.
        activity.runOnUiThread {
            if (destroyed || !::pairingStatus.isInitialized) return@runOnUiThread
            stopScanner(updateStatus = false)
            pairingStatus.text =
                activity.getString(R.string.ui_unexpected_error, describe(error))
        }
    }
    private val random = SecureRandom()
    private val licenses = LicensesScreen(activity, background)

    private var destroyed = false

    /** True between MainActivity.onStart and onStop; callbacks never touch hidden UI. */
    private var started = false
    private var activeTasks = 0

    /** Full sealed QR text; the on-screen copy is capped. Cleared by Done and [destroy]. */
    private var qrText: String? = null
    private var qrBitmap: Bitmap? = null

    private var scanner: CameraQrScanner? = null
    private var scanning = false
    private var scanTextHandled = false

    /** Camera-permission request state; persisted so rotation cannot fake a final denial. */
    private var permissionState = PermissionState.IDLE

    /** True between "Scan" and the preview Surface becoming valid. */
    private var pendingScanStart = false

    /** The clipboard content this screen copied; the clear is content-matched (L5). */
    private var copiedClipboardText: String? = null

    /**
     * Disposals of successful background results that may be dropped when shutdown removes
     * their main-thread callback. Drained by [destroy] after [BackgroundWork.shutdown].
     */
    private val inFlightDisposals = Collections.synchronizedSet(mutableSetOf<() -> Unit>())

    /** Invalidates results from a stopped/previous scanner; only the current token is handled. */
    private var scanToken = 0

    /** Currently shown dialog, dismissed on stop/destroy so it cannot retain this screen. */
    private var dialog: AlertDialog? = null

    private var hasStoredSecret = false
    private var vaultLoaded = false
    private var wrappingKeyPresent = false

    private lateinit var root: ScrollView
    private lateinit var column: LinearLayout
    private lateinit var progress: ProgressBar

    private lateinit var hardwareValue: TextView
    private lateinit var secretPresenceValue: TextView
    private lateinit var versionValue: TextView

    private lateinit var passphraseValue: EditText
    private lateinit var showButton: Button
    private lateinit var scanButton: Button
    private lateinit var stopButton: Button
    private lateinit var settingsButton: Button
    private lateinit var doneButton: Button
    private lateinit var copyButton: Button
    private lateinit var previewView: SurfaceView
    private lateinit var qrImage: ImageView
    private lateinit var qrTextLabel: TextView
    private lateinit var qrTextValue: TextView
    private lateinit var pairingStatus: TextView
    private lateinit var peerValue: TextView

    private lateinit var vaultStatus: TextView
    private lateinit var vaultFingerprintLabel: TextView
    private lateinit var vaultFingerprintValue: TextView
    private lateinit var vaultMessage: TextView
    private lateinit var createButton: Button
    private lateinit var deleteButton: Button
    private lateinit var deleteKeyButton: Button
    private lateinit var vaultRetryButton: Button

    /** Root view to hand to `Activity.setContentView`. */
    val view: View get() = root

    init {
        buildUi()
        loadAppVersion()
        refreshVault()
    }

    // ---------- UI construction ----------

    private fun buildUi() {
        val context = activity
        root = ScrollView(context).apply {
            setBackgroundColor(GuardSyncTheme.BACKGROUND)
            isFillViewport = true
        }
        column = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(context.dp(20), context.dp(20), context.dp(20), context.dp(28))
        }
        root.addView(
            column,
            ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ),
        )
        GuardSyncTheme.applySystemBarInsets(root)

        addToColumn(GuardSyncTheme.title(context, context.getString(R.string.screen_title)))
        addToColumn(GuardSyncTheme.subtitle(context, context.getString(R.string.screen_subtitle)), 4)

        progress = ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            indeterminateTintList = ColorStateList.valueOf(GuardSyncTheme.ACCENT)
            visibility = View.GONE
        }
        addToColumn(progress, 12)

        addToColumn(buildStatusCard(), 16)
        addToColumn(buildPairingCard(), 16)
        addToColumn(buildVaultCard(), 16)
        addToColumn(GuardSyncTheme.footnote(context, context.getString(R.string.footer_note)), 18)
        addToColumn(
            GuardSyncTheme.button(
                context,
                context.getString(R.string.about_open),
                tint = GuardSyncTheme.SURFACE,
                textColor = GuardSyncTheme.TEXT_PRIMARY,
            ).apply { setOnClickListener { licenses.showAbout() } },
            12,
        )

        updateActions()
    }

    private fun buildStatusCard(): LinearLayout {
        val context = activity
        val card = GuardSyncTheme.card(context)
        card.addView(GuardSyncTheme.sectionHeader(context, context.getString(R.string.status_title)))
        hardwareValue = addStatusRow(card, R.string.status_hardware_label)
        secretPresenceValue = addStatusRow(card, R.string.status_secret_label)
        versionValue = addStatusRow(card, R.string.status_version_label)
        // packageManager.getPackageInfo can block on a slow package manager; load it off the
        // UI thread and fill this in when it returns.
        versionValue.setText(R.string.status_version_unknown)
        return card
    }

    private fun addStatusRow(card: LinearLayout, labelRes: Int): TextView {
        val context = activity
        card.addView(
            GuardSyncTheme.label(context, context.getString(labelRes)),
            wrapParams(10),
        )
        val value = GuardSyncTheme.value(context, "")
        card.addView(value, wrapParams(0))
        return value
    }

    private fun buildPairingCard(): LinearLayout {
        val context = activity
        val card = GuardSyncTheme.card(context)
        fun add(view: View, topMarginDp: Int = 0) = card.addView(view, wrapParams(topMarginDp))

        add(GuardSyncTheme.sectionHeader(context, context.getString(R.string.pairing_title)))
        add(GuardSyncTheme.body(context, context.getString(R.string.pairing_explainer)), 8)

        add(GuardSyncTheme.label(context, context.getString(R.string.pairing_passphrase_label)), 12)
        passphraseValue = EditText(context).apply {
            hint = context.getString(
                R.string.pairing_passphrase_hint,
                QrPairing.MIN_PASSPHRASE_CHARS,
            )
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setSingleLine(true)
            // Never let the passphrase reach saved instance state or autofill.
            isSaveEnabled = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            }
            setTextColor(GuardSyncTheme.TEXT_PRIMARY)
            setHintTextColor(GuardSyncTheme.TEXT_SECONDARY)
        }
        add(passphraseValue, 4)
        add(
            GuardSyncTheme.footnote(
                context,
                context.getString(
                    R.string.pairing_passphrase_explainer,
                    QrPairing.MIN_PASSPHRASE_CHARS,
                ),
            ),
            6,
        )

        showButton = GuardSyncTheme.button(context, context.getString(R.string.pairing_show)).apply {
            setOnClickListener { showPairingQr() }
        }
        add(showButton, 12)

        scanButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.pairing_scan),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            setOnClickListener { startScanFlow() }
        }
        add(scanButton, 8)

        stopButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.pairing_stop_scan),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            visibility = View.GONE
            setOnClickListener { stopScanner() }
        }
        add(stopButton, 8)

        settingsButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.pairing_open_settings),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            visibility = View.GONE
            setOnClickListener { host.openAppSettings() }
        }
        add(settingsButton, 8)

        previewView = SurfaceView(context).apply {
            visibility = View.GONE
            contentDescription = context.getString(R.string.pairing_preview_content_description)
            // Surface lifecycle drives scan start/stop; kept local so it cannot be referenced
            // before this view exists.
            holder.addCallback(object : SurfaceHolder.Callback {
                override fun surfaceCreated(holder: SurfaceHolder) {
                    if (pendingScanStart && !destroyed) {
                        pendingScanStart = false
                        beginScan(holder.surface)
                    }
                }

                override fun surfaceChanged(
                    holder: SurfaceHolder,
                    format: Int,
                    width: Int,
                    height: Int,
                ) = Unit

                override fun surfaceDestroyed(holder: SurfaceHolder) {
                    pendingScanStart = false
                    if (scanning) stopScanner(updateStatus = false)
                }
            })
        }
        card.addView(
            previewView,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                context.dp(PREVIEW_HEIGHT_DP),
            ).apply { topMargin = context.dp(12) },
        )

        qrImage = ImageView(context).apply {
            adjustViewBounds = true
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = context.getString(R.string.pairing_qr_content_description)
            setBackgroundColor(GuardSyncTheme.QR_LIGHT)
            visibility = View.GONE
        }
        add(qrImage, 16)

        qrTextLabel = GuardSyncTheme.label(
            context,
            context.getString(R.string.pairing_qr_text_label),
        ).apply { visibility = View.GONE }
        add(qrTextLabel, 14)

        qrTextValue = GuardSyncTheme.mono(context, "").apply {
            visibility = View.GONE
            // The full payload stays in `qrText` for the copy action; the on-screen text is
            // capped so a long sealed payload cannot make the layout enormous.
            maxLines = QR_TEXT_MAX_LINES
            ellipsize = TextUtils.TruncateAt.MIDDLE
        }
        add(qrTextValue, 4)

        copyButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.pairing_copy_qr_text),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            setOnClickListener { copyQrText() }
        }
        add(copyButton, 10)

        doneButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.pairing_done),
            tint = GuardSyncTheme.DANGER,
            textColor = Color.WHITE,
        ).apply {
            setOnClickListener { doneWithPairing() }
        }
        add(doneButton, 8)

        pairingStatus = GuardSyncTheme.body(context, context.getString(R.string.pairing_hint))
        add(pairingStatus, 12)

        peerValue = GuardSyncTheme.mono(context, "").apply { visibility = View.GONE }
        add(peerValue, 8)

        return card
    }

    private fun buildVaultCard(): LinearLayout {
        val context = activity
        val card = GuardSyncTheme.card(context)
        fun add(view: View, topMarginDp: Int = 0) = card.addView(view, wrapParams(topMarginDp))

        add(GuardSyncTheme.sectionHeader(context, context.getString(R.string.vault_title)))
        add(GuardSyncTheme.body(context, context.getString(R.string.vault_explainer)), 8)

        vaultStatus = GuardSyncTheme.value(context, context.getString(R.string.vault_status_loading))
        add(vaultStatus, 10)

        vaultFingerprintLabel = GuardSyncTheme.label(
            context,
            context.getString(R.string.vault_fingerprint_label),
        ).apply { visibility = View.GONE }
        add(vaultFingerprintLabel, 12)

        vaultFingerprintValue = GuardSyncTheme.mono(context, "").apply {
            visibility = View.GONE
        }
        add(vaultFingerprintValue, 4)

        createButton = GuardSyncTheme.button(context, context.getString(R.string.vault_create)).apply {
            setOnClickListener { createPairingSecret() }
        }
        add(createButton, 12)

        deleteButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.vault_delete),
            tint = GuardSyncTheme.DANGER,
            textColor = Color.WHITE,
        ).apply {
            setOnClickListener { confirmDeletePairingSecret() }
        }
        add(deleteButton, 8)

        deleteKeyButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.vault_delete_key),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            visibility = View.GONE
            setOnClickListener { confirmDeleteWrappingKey() }
        }
        add(deleteKeyButton, 8)

        vaultRetryButton = GuardSyncTheme.button(
            context,
            context.getString(R.string.vault_retry),
            tint = GuardSyncTheme.SURFACE,
            textColor = GuardSyncTheme.TEXT_PRIMARY,
        ).apply {
            visibility = View.GONE
            setOnClickListener { refreshVault() }
        }
        add(vaultRetryButton, 8)

        vaultMessage = GuardSyncTheme.body(context, "").apply { visibility = View.GONE }
        add(vaultMessage, 10)

        return card
    }

    private fun addToColumn(view: View, topMarginDp: Int = 0) {
        column.addView(view, wrapParams(topMarginDp))
    }

    private fun wrapParams(topMarginDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply {
            topMargin = activity.dp(topMarginDp)
        }

    // ---------- status / vault ----------

    @Suppress("DEPRECATION")
    private fun appVersionLabel(): String = try {
        val info = activity.packageManager.getPackageInfo(activity.packageName, 0)
        val name = info.versionName ?: activity.getString(R.string.status_version_unknown)
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            info.versionCode.toLong()
        }
        activity.getString(R.string.status_version_value, name, code)
    } catch (e: PackageManager.NameNotFoundException) {
        activity.getString(R.string.status_version_unknown)
    }

    /** Read the version on the worker thread; the TextView is touched only on the main thread. */
    private fun loadAppVersion() {
        try {
            background.execute {
                val label = appVersionLabel()
                background.postToMain {
                    if (!destroyed) versionValue.text = label
                }
            }
        } catch (e: RejectedExecutionException) {
            // Screen is shutting down; the placeholder stays.
        }
    }

    private fun refreshVault() {
        runBackground(
            work = { loadVaultSnapshot() },
            onSuccess = { snapshot -> renderVault(snapshot) },
            onFailure = { error -> showVaultError(error) },
        )
    }

    private fun loadVaultSnapshot(): VaultSnapshot {
        val keystore = AndroidKeystore()
        val store = SecretStore(activity.applicationContext, keystore)
        val hardware = keystore.hardwareStatus()
        val present = store.contains(PairingSecret.STORE_NAME)
        var fingerprint: String? = null
        var readError: String? = null
        if (present) {
            try {
                fingerprint = readFingerprint(store)
            } catch (error: Throwable) {
                // The ciphertext exists but cannot be unwrapped (e.g. wrapping key lost). The
                // snapshot still reports presence so the user can delete it.
                readError = describe(error)
            }
        }
        return VaultSnapshot(hardware, present, fingerprint, readError)
    }

    private fun readFingerprint(store: SecretStore): String? {
        val secret = store.get(PairingSecret.STORE_NAME) ?: return null
        return try {
            PairingSecret.fingerprint(secret)
        } finally {
            GSK1.wipe(secret)
        }
    }

    private fun renderVault(snapshot: VaultSnapshot) {
        hasStoredSecret = snapshot.secretPresent
        wrappingKeyPresent = snapshot.hardware != HardwareStatus.Unavailable
        vaultLoaded = true
        hardwareValue.setText(hardwareStatusLabel(snapshot.hardware))
        secretPresenceValue.setText(
            if (snapshot.secretPresent) {
                R.string.status_secret_present
            } else {
                R.string.status_secret_absent
            },
        )
        hideVaultMessage()
        when {
            snapshot.secretPresent && snapshot.readError != null -> {
                vaultStatus.setText(R.string.vault_status_unreadable)
                showVaultMessage(R.string.vault_unreadable, error = true)
            }
            snapshot.secretPresent -> vaultStatus.setText(R.string.vault_status_present)
            else -> vaultStatus.setText(R.string.vault_status_absent)
        }
        val fingerprint = snapshot.fingerprint
        vaultFingerprintLabel.visibility = if (fingerprint != null) View.VISIBLE else View.GONE
        vaultFingerprintValue.visibility = if (fingerprint != null) View.VISIBLE else View.GONE
        vaultFingerprintValue.text = fingerprint ?: ""
        vaultRetryButton.visibility = View.GONE
        updateActions()
    }

    private fun showVaultError(error: Throwable) {
        vaultLoaded = false
        hardwareValue.setText(R.string.status_hardware_unknown)
        secretPresenceValue.setText(R.string.status_secret_unknown)
        vaultStatus.setText(R.string.vault_status_unavailable)
        vaultFingerprintLabel.visibility = View.GONE
        vaultFingerprintValue.visibility = View.GONE
        vaultFingerprintValue.text = ""
        vaultRetryButton.visibility = View.VISIBLE
        vaultMessage.visibility = View.VISIBLE
        vaultMessage.setTextColor(GuardSyncTheme.DANGER)
        vaultMessage.text = activity.getString(R.string.vault_error, describe(error))
        updateActions()
    }

    private fun createPairingSecret() {
        hideVaultMessage()
        runBackground(
            work = {
                val secret = PairingSecret.generate(random)
                try {
                    SecretStore(activity.applicationContext).put(PairingSecret.STORE_NAME, secret)
                } finally {
                    GSK1.wipe(secret)
                }
                loadVaultSnapshot()
            },
            onSuccess = { snapshot ->
                renderVault(snapshot)
                showVaultMessage(R.string.vault_created, error = false)
            },
            onFailure = { error -> showVaultError(error) },
        )
    }

    private fun confirmDeletePairingSecret() {
        showDialog(
            AlertDialog.Builder(activity)
                .setTitle(R.string.vault_delete_confirm_title)
                .setMessage(R.string.vault_delete_confirm_message_exact)
                .setPositiveButton(R.string.vault_delete) { _, _ -> deletePairingSecret() }
                .setNegativeButton(R.string.dialog_cancel, null),
        )
    }

    private fun deletePairingSecret() {
        hideVaultMessage()
        runBackground(
            work = {
                val store = SecretStore(activity.applicationContext)
                val existed = store.contains(PairingSecret.STORE_NAME)
                var removed = false
                var keyError: String? = null
                try {
                    // Atomic emptiness check + key deletion under the keystore's lock.
                    removed = store.removeAndDeleteKeyWhenEmpty(PairingSecret.STORE_NAME)
                } catch (error: Throwable) {
                    // The blob is removed before the key is deleted; on failure report what is
                    // actually true instead of assuming either outcome.
                    removed = !store.contains(PairingSecret.STORE_NAME)
                    keyError = describe(error)
                }
                val keyRemains = try {
                    AndroidKeystore().hasKey()
                } catch (error: Throwable) {
                    true // cannot prove deletion; never claim it
                }
                DeleteOutcome(existed, removed, keyError, keyRemains, loadVaultSnapshot())
            },
            onSuccess = { outcome ->
                renderVault(outcome.snapshot)
                when {
                    !outcome.existed -> showVaultMessage(
                        R.string.vault_delete_nothing,
                        error = false,
                    )
                    !outcome.removed -> showVaultMessage(R.string.vault_delete_failed, error = true)
                    outcome.keyError != null -> showVaultMessage(
                        activity.getString(R.string.vault_deleted_key_failed, outcome.keyError),
                        error = true,
                    )
                    !outcome.keyRemains -> showVaultMessage(
                        R.string.vault_deleted_key_deleted,
                        error = false,
                    )
                    else -> showVaultMessage(R.string.vault_deleted, error = false)
                }
            },
            onFailure = { error -> showVaultError(error) },
        )
    }

    private fun confirmDeleteWrappingKey() {
        showDialog(
            AlertDialog.Builder(activity)
                .setTitle(R.string.vault_delete_key_confirm_title)
                .setMessage(R.string.vault_delete_key_confirm_message)
                .setPositiveButton(R.string.vault_delete_key) { _, _ -> deleteWrappingKey() }
                .setNegativeButton(R.string.dialog_cancel, null),
        )
    }

    /**
     * Removes an orphan wrapping key (a key with no stored secret, e.g. after a failed first
     * write). [SecretStore.deleteKeyWhenEmpty] refuses while any blob remains.
     */
    private fun deleteWrappingKey() {
        hideVaultMessage()
        runBackground(
            work = {
                val deleted = SecretStore(activity.applicationContext).deleteKeyWhenEmpty()
                KeyDeleteOutcome(deleted, loadVaultSnapshot())
            },
            onSuccess = { outcome ->
                renderVault(outcome.snapshot)
                if (outcome.deleted) {
                    showVaultMessage(R.string.vault_key_deleted, error = false)
                } else {
                    showVaultMessage(R.string.vault_key_delete_blocked, error = true)
                }
            },
            onFailure = { error -> showVaultError(error) },
        )
    }

    private fun showVaultMessage(resId: Int, error: Boolean) {
        showVaultMessage(activity.getString(resId), error)
    }

    private fun showVaultMessage(text: CharSequence, error: Boolean) {
        vaultMessage.visibility = View.VISIBLE
        vaultMessage.setTextColor(if (error) GuardSyncTheme.DANGER else GuardSyncTheme.ACCENT)
        vaultMessage.text = text
    }

    private fun hideVaultMessage() {
        vaultMessage.visibility = View.GONE
        vaultMessage.text = ""
    }

    private fun hardwareStatusLabel(status: HardwareStatus): Int = when (status) {
        HardwareStatus.Unavailable -> R.string.status_hardware_unavailable
        HardwareStatus.Software -> R.string.status_hardware_software
        HardwareStatus.TrustedEnvironment -> R.string.status_hardware_tee
        HardwareStatus.StrongBox -> R.string.status_hardware_strongbox
        HardwareStatus.Unknown -> R.string.status_hardware_unknown
    }

    // ---------- pairing QR ----------

    private fun showPairingQr() {
        val passphrase = readPassphrase() ?: return
        pairingStatus.setText(R.string.pairing_generating)
        val queued = runBackground(
            work = {
                try {
                    val deviceId = DeviceIdentity.stableDeviceId(activity)
                    val deviceName = DeviceIdentity.deviceName()
                        ?: activity.getString(R.string.device_name_fallback)
                    val identity = DeviceIdentity.randomPublicIdentifier(random)
                    val ephemeral = DeviceIdentity.randomPublicIdentifier(random)
                    try {
                        val payload = QrPairing.newPayload(
                            deviceId = deviceId,
                            deviceName = deviceName,
                            identityPublic = identity,
                            ephemeralPublic = ephemeral,
                        )
                        // The passphrase seals the QR and never becomes part of it; the other
                        // device needs the same passphrase to open it.
                        val text = QrPairing.sealToQrWithPassphrase(payload, passphrase)
                        val matrix = QrPairing.renderQr(text)
                        val scale = (QR_TARGET_PIXELS / (matrix.size + 2 * QR_BORDER))
                            .coerceIn(2, 12)
                        val bitmap = matrix.toBitmap(
                            scale = scale,
                            border = QR_BORDER,
                            darkColor = GuardSyncTheme.QR_DARK,
                            lightColor = GuardSyncTheme.QR_LIGHT,
                        )
                        PairingQr(text, bitmap)
                    } finally {
                        identity.fill(0)
                        ephemeral.fill(0)
                    }
                } finally {
                    // The passphrase copy owned by this task is wiped even on failure.
                    passphrase.fill('\u0000')
                }
            },
            onDiscard = { passphrase.fill('\u0000') },
            dispose = { qr -> qr.bitmap.recycle() },
            onSuccess = { qr -> renderPairingQr(qr) },
            onFailure = { error ->
                pairingStatus.text = activity.getString(R.string.pairing_generate_failed, describe(error))
            },
        )
        if (!queued) passphrase.fill('\u0000')
    }

    private fun renderPairingQr(qr: PairingQr) {
        qrText = qr.text
        qrBitmap?.recycle()
        qrBitmap = qr.bitmap
        qrImage.setImageBitmap(qr.bitmap)
        qrImage.visibility = View.VISIBLE
        qrTextLabel.visibility = View.VISIBLE
        qrTextValue.text = qr.text
        qrTextValue.visibility = View.VISIBLE
        pairingStatus.setText(R.string.pairing_ready)
        updateActions()
    }

    private fun doneWithPairing() {
        qrText = null
        qrImage.setImageDrawable(null)
        qrBitmap?.recycle()
        qrBitmap = null
        qrTextLabel.visibility = View.GONE
        qrTextValue.text = ""
        qrTextValue.visibility = View.GONE
        // L6: the previous scan's peer text must not survive into a new session.
        peerValue.text = ""
        peerValue.visibility = View.GONE
        passphraseValue.text.clear()
        // Done is a focused, explicit action, so clearing the clipboard here really works.
        val copied = copiedClipboardText
        if (copied != null) {
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            if (clipboard != null) clearClipboardIfMatches(clipboard, copied)
            copiedClipboardText = null
        }
        pairingStatus.setText(R.string.pairing_session_cleared)
        updateActions()
    }

    private fun copyQrText() {
        val text = qrText ?: return
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(CLIPBOARD_LABEL, text)
        // Mark the clip sensitive (API 24+ extras; the constant is a compile-time string, so
        // platforms without the Android 13 redaction behavior simply ignore it).
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        clipboard.setPrimaryClip(clip)
        copiedClipboardText = text
        // Honest description: this is the sealed QR payload (ciphertext), not the passphrase
        // or a key. An automatic clear cannot be guaranteed while backgrounded (no clipboard
        // access without focus) or after rotation, so the UI promises only what it does:
        // clearing on Done (and best-effort on finish).
        pairingStatus.setText(R.string.pairing_qr_copied_sensitive)
    }

    /** Clear the clipboard only if it still holds exactly the text this screen copied. */
    private fun clearClipboardIfMatches(clipboard: ClipboardManager, copied: String) {
        val clip = clipboard.primaryClip ?: return
        val current = clip.getItemAt(0)?.text?.toString() ?: return
        if (current != copied) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    // ---------- scanning ----------

    private fun startScanFlow() {
        // Validate (and show the precise empty/too-short error) before opening the camera; the
        // copy is only for the check and is wiped immediately.
        val checked = readPassphrase() ?: return
        checked.fill('\u0000')
        if (scanning) return
        if (activity.checkSelfPermission(Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            permissionState = PermissionState.IDLE
            startScanner()
        } else {
            permissionState = PermissionState.REQUESTING
            pairingStatus.setText(R.string.pairing_scan_requesting_permission)
            host.requestCameraPermission()
        }
    }

    /** Called by `MainActivity.onRequestPermissionsResult` for the camera request. */
    fun onCameraPermissionResult(result: CameraPermissionResult) {
        if (destroyed) return
        val wasRequesting = permissionState == PermissionState.REQUESTING
        when (result) {
            CameraPermissionResult.GRANTED -> {
                settingsButton.visibility = View.GONE
                // Always surface the grant, but only consume a pending request while the host
                // is started: a result delivered while stopped stays pending for onHostStart.
                pairingStatus.setText(R.string.pairing_scan_permission_granted)
                if (started) {
                    permissionState = PermissionState.IDLE
                    when {
                        hasPassphrase() -> startScanner()
                        wasRequesting -> pairingStatus.setText(R.string.pairing_passphrase_lost)
                    }
                }
            }
            CameraPermissionResult.DENIED -> {
                // Only a real callback may produce the final-denial state.
                permissionState = PermissionState.DENIED
                pairingStatus.setText(R.string.pairing_scan_permission_denied)
                if (!activity.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
                    settingsButton.visibility = View.VISIBLE
                }
            }
            CameraPermissionResult.CANCELLED -> {
                // The dialog was dismissed, not denied: no denial copy, no settings shortcut.
                permissionState = PermissionState.IDLE
                pairingStatus.setText(R.string.pairing_scan_permission_cancelled)
            }
        }
    }

    /** Boolean convenience for callers that cannot express cancellation. */
    fun onCameraPermissionResult(granted: Boolean) {
        onCameraPermissionResult(
            if (granted) CameraPermissionResult.GRANTED else CameraPermissionResult.DENIED,
        )
    }

    /**
     * Reconcile permission state after returning to the foreground (F12).
     *
     * [PermissionState.REQUESTING] is restored from saved state: if CAMERA is granted now, the
     * scan resumes (only when the passphrase survived - it is never saved); if it is not, the
     * request stays pending because "no rationale" is also true before the first answer.
     * [PermissionState.DENIED] is only ever set by a real result callback.
     */
    fun onHostStart() {
        if (destroyed) return
        started = true
        val granted = activity.checkSelfPermission(Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (granted) {
            settingsButton.visibility = View.GONE
            when (permissionState) {
                PermissionState.REQUESTING -> {
                    permissionState = PermissionState.IDLE
                    if (hasPassphrase()) {
                        startScanner()
                    } else {
                        pairingStatus.setText(R.string.pairing_passphrase_lost)
                    }
                }
                PermissionState.DENIED -> {
                    // Permission was granted from Settings while we were away.
                    permissionState = PermissionState.IDLE
                    pairingStatus.setText(R.string.pairing_scan_permission_granted)
                }
                PermissionState.IDLE -> Unit
            }
        } else if (permissionState == PermissionState.DENIED) {
            pairingStatus.setText(R.string.pairing_scan_permission_denied)
            if (!activity.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) {
                settingsButton.visibility = View.VISIBLE
            }
        }
    }

    private fun hasPassphrase(): Boolean =
        ::passphraseValue.isInitialized && passphraseValue.text.isNotEmpty()

    /**
     * Copies the passphrase out of the field as a wipeable array; shows an error when it is
     * empty or shorter than the minimum QrPairing enforces.
     */
    private fun readPassphrase(): CharArray? {
        val editable = passphraseValue.text
        if (editable.isEmpty()) {
            pairingStatus.setText(R.string.pairing_passphrase_required)
            return null
        }
        if (editable.length < QrPairing.MIN_PASSPHRASE_CHARS) {
            pairingStatus.text = activity.getString(
                R.string.pairing_passphrase_too_short,
                QrPairing.MIN_PASSPHRASE_CHARS,
            )
            return null
        }
        return CharArray(editable.length) { editable[it] }
    }

    /** Surface the camera preview, then start once its Surface exists (M6). */
    private fun startScanner() {
        if (destroyed || !started || scanning) return
        if (!hasPassphrase()) {
            pairingStatus.setText(R.string.pairing_passphrase_required)
            return
        }
        settingsButton.visibility = View.GONE
        val surface = previewView.holder.surface
        if (previewView.holder.surface.isValid) {
            beginScan(surface)
        } else {
            pendingScanStart = true
            previewView.visibility = View.VISIBLE
        }
    }

    /** The preview Surface is ready; create and start the scanner with it. */
    private fun beginScan(previewSurface: Surface) {
        if (destroyed || !started || scanning) return
        val token = ++scanToken
        scanning = true
        scanTextHandled = false
        previewView.visibility = View.VISIBLE
        pairingStatus.setText(R.string.pairing_scanning)
        updateActions()
        try {
            background.execute {
                // Camera enumeration is a blocking binder call; never run it on the UI thread.
                val qrScanner = CameraQrScanner(
                    context = activity,
                    decoder = QrDecoderZxing(),
                    listener = CameraQrScanner.QrScanListener { result ->
                        onScanResult(token, result)
                    },
                    previewSurface = previewSurface,
                )
                val cameraId = try {
                    qrScanner.pickCameraId()
                } catch (error: Throwable) {
                    null
                }
                background.postToMain {
                    if (destroyed || !started || !scanning || token != scanToken) {
                        qrScanner.stop()
                        return@postToMain
                    }
                    if (cameraId == null) {
                        qrScanner.stop()
                        scanning = false
                        previewView.visibility = View.GONE
                        pairingStatus.setText(R.string.pairing_scan_no_camera)
                        updateActions()
                        return@postToMain
                    }
                    scanner = qrScanner
                    try {
                        qrScanner.start(cameraId)
                    } catch (error: Throwable) {
                        qrScanner.stop()
                        scanner = null
                        scanning = false
                        previewView.visibility = View.GONE
                        pairingStatus.text = activity.getString(
                            R.string.pairing_scan_error,
                            describe(error),
                        )
                        updateActions()
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            scanning = false
            previewView.visibility = View.GONE
            updateActions()
        }
    }

    private fun onScanResult(token: Int, result: CameraQrScanner.QrScanResult) {
        background.postToMain {
            if (destroyed || !started || !scanning || token != scanToken) return@postToMain
            when (result) {
                is CameraQrScanner.QrScanResult.Decoded -> {
                    if (scanTextHandled) return@postToMain
                    scanTextHandled = true
                    stopScanner(updateStatus = false)
                    openScannedText(result.text)
                }
                is CameraQrScanner.QrScanResult.Error -> {
                    stopScanner(updateStatus = false)
                    pairingStatus.text = activity.getString(
                        R.string.pairing_scan_error,
                        result.message,
                    )
                }
            }
        }
    }

    private fun openScannedText(text: String) {
        val passphrase = readPassphrase() ?: return
        pairingStatus.setText(R.string.pairing_scan_opening)
        val queued = runBackground(
            work = {
                try {
                    // M4: a QR older than ten minutes is rejected, so a stale payload cannot
                    // be replayed later. Replay state is QrPairing's in-memory cache and is
                    // deliberately not persisted here: the age bound is what limits replay
                    // after a process restart, and seeding the cache would need an API it
                    // does not expose.
                    val payload = QrPairing.openSealedWithPassphrase(
                        qrText = text,
                        passphrase = passphrase,
                        maxAgeSecs = MAX_SCAN_AGE_SECS,
                    )
                    val peerIdentity = payload.identityPublic()
                    val ownIdentity = DeviceIdentity.ownIdentityPublic(activity)
                    val fingerprint = try {
                        QrPairing.safetyNumber(peerIdentity, ownIdentity)
                    } finally {
                        peerIdentity.fill(0)
                        ownIdentity.fill(0)
                    }
                    PeerScan(payload, fingerprint)
                } finally {
                    passphrase.fill('\u0000')
                }
            },
            onDiscard = { passphrase.fill('\u0000') },
            // A result that arrives after destroy is never shown, so its replay entry is
            // discarded instead of blocking a retry in the same process.
            dispose = { scan -> discardReplayEntry(scan.payload) },
            onSuccess = { scan -> onPeerPayload(scan.payload, scan.fingerprint) },
            onFailure = { error -> showScanOpenError(error) },
        )
        if (!queued) passphrase.fill('\u0000')
    }

    /**
     * Map an open failure to honest copy. The QR layer has no typed reason for the max-age and
     * clock cases (both are [QrPairingException.Expired]), so they are recognized by their
     * message; everything else keeps the generic error.
     */
    private fun showScanOpenError(error: Throwable) {
        val detail = (error as? QrPairingException)?.message.orEmpty()
        pairingStatus.text = when {
            error is QrPairingException.Expired && detail.contains("clock", ignoreCase = true) ->
                activity.getString(R.string.pairing_scan_clock_skew)
            error is QrPairingException.Expired && detail.contains("maxAge", ignoreCase = true) ->
                activity.getString(R.string.pairing_scan_too_old)
            else -> activity.getString(R.string.pairing_scan_open_failed, describe(error))
        }
    }

    private fun onPeerPayload(payload: QrPairingPayload, fingerprint: String) {
        if (!started) {
            // The host stopped while the payload was opening: never show a dialog over a
            // hidden activity, and discard the replay entry so the QR can be scanned again.
            discardReplayEntry(payload)
            return
        }
        val name = isolate(
            displaySafe(payload.deviceName)
                .ifEmpty { activity.getString(R.string.device_name_fallback) },
        )
        val deviceId = isolate(
            displaySafe(payload.deviceId)
                .ifEmpty { activity.getString(R.string.pairing_value_unprintable) },
        )
        val isolatedFingerprint = isolate(fingerprint)
        peerValue.text = activity.getString(
            R.string.pairing_scan_peer_value,
            name,
            deviceId,
            isolatedFingerprint,
        )
        peerValue.visibility = View.VISIBLE
        pairingStatus.setText(R.string.pairing_scan_opened)
        var confirmed = false
        showDialog(
            AlertDialog.Builder(activity)
                .setTitle(R.string.pairing_confirm_title)
                .setMessage(
                    activity.getString(
                        R.string.pairing_confirm_message,
                        name,
                        deviceId,
                        isolatedFingerprint,
                    ),
                )
                .setPositiveButton(R.string.pairing_confirm_accept) { _, _ ->
                    confirmed = true
                    pairingStatus.text = activity.getString(R.string.pairing_confirmed, name)
                }
                .setNegativeButton(R.string.pairing_confirm_cancel) { _, _ ->
                    pairingStatus.setText(R.string.pairing_rejected)
                },
        ) {
            // M2: discard exactly this payload's replay entry - never the whole cache, which
            // would re-arm every consumed payload and reset the clock high-water mark.
            if (!confirmed) discardReplayEntry(payload)
        }
    }

    /** FSI/PDI around one untrusted displayed value (L4). */
    private fun isolate(value: String): String = ISOLATE_START + value + ISOLATE_END

    /**
     * M2: forget the replay record of the payload being abandoned so it can be scanned again.
     * Per-nonce removal keeps every other consumed payload protected. Failure to discard is
     * not worth crashing the UI for; the payload simply stays marked as seen.
     */
    private fun discardReplayEntry(payload: QrPairingPayload) {
        runCatching { QrPairing.discardReplayEntry(payload.nonceB64) }
    }

    /**
     * Display-safe copy of a peer-supplied string. Strips control, format (including bidi
     * overrides/isolates), separator, private-use and unpaired-surrogate code points so a
     * hostile device name/id cannot spoof or reorder the confirmation dialog. Not a secret.
     */
    private fun displaySafe(raw: String): String {
        val out = StringBuilder(raw.length)
        var index = 0
        while (index < raw.length) {
            val codePoint = raw.codePointAt(index)
            index += Character.charCount(codePoint)
            when (Character.getType(codePoint)) {
                Character.CONTROL.toInt(),
                Character.FORMAT.toInt(),
                Character.LINE_SEPARATOR.toInt(),
                Character.PARAGRAPH_SEPARATOR.toInt(),
                Character.PRIVATE_USE.toInt(),
                Character.SURROGATE.toInt(),
                Character.UNASSIGNED.toInt(),
                -> continue
            }
            out.appendCodePoint(codePoint)
        }
        return out.toString()
    }

    private fun stopScanner(updateStatus: Boolean = true) {
        scanToken++ // ignore anything the stopped scanner still posts
        pendingScanStart = false
        scanner?.stop()
        scanner = null
        scanning = false
        if (::previewView.isInitialized) previewView.visibility = View.GONE
        if (updateStatus) pairingStatus.setText(R.string.pairing_scan_stopped)
        updateActions()
    }

    /** Stop the camera when the activity leaves the foreground; called from `MainActivity.onStop`. */
    fun onHostStop() {
        started = false
        dismissDialog()
        licenses.dismiss()
        if (scanning) stopScanner(updateStatus = false)
    }

    // ---------- background work ----------

    /**
     * Run [work] on the background executor, then deliver the result on the main thread.
     *
     * [dispose] is invoked for a successful result that arrives after [destroy] so key material
     * and bitmaps are still released. Buttons are disabled while any task is active.
     */
    /**
     * Run [work] on the background executor, then deliver the result on the main thread.
     *
     * [dispose] is invoked for a successful result that can no longer be delivered (screen
     * destroyed, or the main-thread callback dropped by shutdown) so key material and bitmaps
     * are still released. [onDiscard] runs if the task itself is dropped before starting (e.g.
     * to wipe a captured passphrase). Buttons are disabled while any task is active.
     *
     * @return true when the work was queued; false when the screen is gone or the executor is
     * shut down, so callers can release anything they prepared for [work].
     */
    private fun <T> runBackground(
        work: () -> T,
        onDiscard: (() -> Unit)? = null,
        dispose: (T) -> Unit = {},
        onSuccess: (T) -> Unit,
        onFailure: (Throwable) -> Unit,
    ): Boolean {
        if (destroyed) return false
        activeTasks++
        progress.visibility = View.VISIBLE
        updateActions()
        try {
            background.execute(onDiscard) {
                val result = runCatching(work)
                val value = result.getOrNull()
                // Registered before posting: if shutdown removes the queued callback,
                // destroy() drains this set and disposes the result instead of leaking it.
                val disposal: (() -> Unit)? = if (value != null) {
                    val d = { dispose(value) }
                    inFlightDisposals.add(d)
                    d
                } else {
                    null
                }
                val posted = background.postToMain {
                    // Only the owner (this callback or destroy) may dispose, exactly once.
                    val ownsResult = disposal == null || inFlightDisposals.remove(disposal)
                    if (destroyed) {
                        if (ownsResult) disposal?.invoke()
                        return@postToMain
                    }
                    activeTasks--
                    progress.visibility = if (activeTasks == 0) View.GONE else View.VISIBLE
                    result.fold(onSuccess, onFailure)
                    updateActions()
                }
                if (!posted && disposal != null && inFlightDisposals.remove(disposal)) {
                    // Shutdown raced the post: dispose here on the worker thread.
                    disposal.invoke()
                }
            }
            return true
        } catch (e: RejectedExecutionException) {
            activeTasks--
            progress.visibility = if (activeTasks == 0) View.GONE else View.VISIBLE
            updateActions()
            return false
        }
    }

    private fun updateActions() {
        if (destroyed) return
        val busy = activeTasks > 0
        showButton.isEnabled = !busy && !scanning
        scanButton.isEnabled = !busy && !scanning
        stopButton.visibility = if (scanning) View.VISIBLE else View.GONE
        stopButton.isEnabled = scanning
        settingsButton.isEnabled = !busy
        doneButton.isEnabled = !busy && !scanning
        copyButton.isEnabled = !busy && qrText != null
        createButton.isEnabled = !busy && vaultLoaded && !hasStoredSecret
        deleteButton.isEnabled = !busy && vaultLoaded && hasStoredSecret
        deleteKeyButton.visibility =
            if (wrappingKeyPresent && !hasStoredSecret) View.VISIBLE else View.GONE
        deleteKeyButton.isEnabled = !busy && vaultLoaded
        vaultRetryButton.isEnabled = !busy
    }

    /**
     * Release all held material and stop the camera/executor.
     *
     * Called from `MainActivity.onDestroy`; clears the passphrase field and recycles the
     * QR bitmap. No secret is ever placed in saved instance state, so nothing survives
     * recreation; [saveState]/[restoreState] carry only the non-secret pending-permission flag.
     */
    fun destroy() {
        if (destroyed) return
        destroyed = true
        started = false
        dismissDialog()
        licenses.dismiss()
        scanToken++
        pendingScanStart = false
        scanner?.stop()
        scanner = null
        scanning = false
        qrText = null
        if (::qrImage.isInitialized) qrImage.setImageDrawable(null)
        qrBitmap?.recycle()
        qrBitmap = null
        if (::passphraseValue.isInitialized) passphraseValue.text.clear()
        if (!activity.isChangingConfigurations) {
            // Leaving for good (not a rotation): do not leave the sealed payload on the
            // clipboard. A rotation keeps it so the user can still paste it.
            val copied = copiedClipboardText
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            if (copied != null && clipboard != null) clearClipboardIfMatches(clipboard, copied)
        }
        background.shutdown()
        // shutdown() removed queued callbacks and ran the discard cleanups of never-started
        // tasks. Any successful result still registered can no longer be delivered, so dispose
        // it here (on the main thread) instead of leaking it.
        val pendingDisposals = synchronized(inFlightDisposals) {
            inFlightDisposals.toList().also { inFlightDisposals.clear() }
        }
        pendingDisposals.forEach { runCatching { it() } }
    }

    // ---------- recreation / dialogs ----------

    /** Persist only non-secret UI state; the passphrase and QR text are never saved. */
    fun saveState(outState: Bundle) {
        outState.putString(STATE_PERMISSION, permissionState.name)
    }

    /** Restore non-secret UI state after recreation (e.g. while the permission dialog is up). */
    fun restoreState(savedState: Bundle?) {
        if (savedState == null || destroyed) return
        permissionState = PermissionState.values()
            .firstOrNull { it.name == savedState.getString(STATE_PERMISSION) }
            ?: PermissionState.IDLE
        when (permissionState) {
            PermissionState.REQUESTING ->
                pairingStatus.setText(R.string.pairing_scan_requesting_permission)
            PermissionState.DENIED ->
                pairingStatus.setText(R.string.pairing_scan_permission_denied)
            PermissionState.IDLE -> Unit
        }
    }

    /** Show [builder]'s dialog, replacing any previous one, and keep a reference to dismiss it. */
    private fun showDialog(builder: AlertDialog.Builder, onDismiss: (() -> Unit)? = null) {
        // Detach the previous dialog's dismissal hook before dismissing it: replacing a dialog
        // must not look like a user cancel (M2 keeps the replay entry intact on replacement).
        val previous = dialog
        dialog = null
        previous?.setOnDismissListener(null)
        previous?.dismiss()
        val created = builder.create()
        created.setOnDismissListener {
            if (dialog === created) dialog = null
            onDismiss?.invoke()
        }
        dialog = created
        created.show()
        // FLAG_SECURE is per window: a dialog does not inherit the activity's flag.
        created.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // Tapjacking: ignore touches while another window is on top of the dialog's buttons.
        intArrayOf(
            AlertDialog.BUTTON_POSITIVE,
            AlertDialog.BUTTON_NEGATIVE,
            AlertDialog.BUTTON_NEUTRAL,
        ).forEach { which ->
            created.getButton(which)?.filterTouchesWhenObscured = true
        }
    }

    private fun dismissDialog() {
        val current = dialog
        dialog = null
        current?.dismiss()
    }

    private fun describe(error: Throwable): String =
        error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName

    private data class VaultSnapshot(
        val hardware: HardwareStatus,
        val secretPresent: Boolean,
        val fingerprint: String?,
        val readError: String?,
    )

    private class DeleteOutcome(
        val existed: Boolean,
        val removed: Boolean,
        val keyError: String?,
        val keyRemains: Boolean,
        val snapshot: VaultSnapshot,
    )

    private class KeyDeleteOutcome(
        val deleted: Boolean,
        val snapshot: VaultSnapshot,
    )

    private class PairingQr(
        val text: String,
        val bitmap: Bitmap,
    )

    private class PeerScan(
        val payload: QrPairingPayload,
        val fingerprint: String,
    )

    private companion object {
        /** Quiet zone in modules (QR spec recommends 4). */
        const val QR_BORDER = 4

        /** Target bitmap edge in pixels; scaled down for large payloads to bound memory. */
        const val QR_TARGET_PIXELS = 1000

        /** Visible lines of QR text; the full payload stays behind the copy action. */
        const val QR_TEXT_MAX_LINES = 3

        /** Clipboard label used to recognize (and only clear) our own clip. Not secret. */
        const val CLIPBOARD_LABEL = "GuardSync sealed QR payload"

        /** Saved-state key for the permission request state (an enum name, no secret). */
        const val STATE_PERMISSION = "com.guardsync.PERMISSION_STATE"

        /** Unicode first-strong isolate / pop directional isolate for untrusted fields (L4). */
        const val ISOLATE_START = "\u2068"
        const val ISOLATE_END = "\u2069"

        /** Camera preview height in dp. */
        const val PREVIEW_HEIGHT_DP = 240

        /** Reject QR payloads older than ten minutes when opening (M4). */
        const val MAX_SCAN_AGE_SECS = 10L * 60L
    }
}
