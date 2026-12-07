// SPDX-License-Identifier: GPL-3.0-only
package com.guardsync

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import com.guardsync.ui.GuardSyncTheme
import com.guardsync.ui.PairingScreen

/**
 * GuardSync Android entry point.
 *
 * Hosts the single-screen pairing UI ([PairingScreen]) and owns the responsibilities the screen
 * cannot perform alone: the runtime CAMERA permission request ([Activity.requestPermissions])
 * and opening this app's settings page after a denial.
 *
 * No secret is placed in saved instance state: only the non-secret permission-request state
 * survives recreation. The in-memory passphrase lives in [PairingScreen] and is wiped in
 * [onDestroy]. The window is FLAG_SECURE so pairing QR text, peer fingerprints and the secret
 * fingerprint never reach screenshots or the recents thumbnail.
 */
class MainActivity : Activity(), PairingScreen.Host {

    private lateinit var screen: PairingScreen

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // L13: block screenshots / screen recording / recents preview of secret-derived UI.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        GuardSyncTheme.applyToWindow(window)
        screen = PairingScreen(this, this)
        // Restores only the pending-permission flag; the pairing key is never saved.
        screen.restoreState(savedInstanceState)
        setContentView(screen.view)
    }

    override fun onStart() {
        super.onStart()
        if (::screen.isInitialized) screen.onHostStart()
    }

    override fun requestCameraPermission() {
        requestPermissions(arrayOf(Manifest.permission.CAMERA), REQUEST_CAMERA)
    }

    override fun openAppSettings() {
        startActivity(
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", packageName, null),
            ),
        )
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != REQUEST_CAMERA) return
        // Match the permission itself, not just the request code. The platform reports an
        // interrupted dialog as *empty* permissions and grantResults arrays: since CAMERA is
        // the only request this activity makes, the request code identifies that as a cancel.
        val result = when {
            permissions.isEmpty() && grantResults.isEmpty() ->
                PairingScreen.CameraPermissionResult.CANCELLED
            permissions.size == 1 && permissions[0] == Manifest.permission.CAMERA -> {
                when {
                    grantResults.isEmpty() -> PairingScreen.CameraPermissionResult.CANCELLED
                    grantResults.size != permissions.size -> return
                    grantResults[0] == PackageManager.PERMISSION_GRANTED ->
                        PairingScreen.CameraPermissionResult.GRANTED
                    else -> PairingScreen.CameraPermissionResult.DENIED
                }
            }
            else -> return
        }
        if (::screen.isInitialized) screen.onCameraPermissionResult(result)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        if (::screen.isInitialized) screen.saveState(outState)
        super.onSaveInstanceState(outState)
    }

    override fun onStop() {
        if (::screen.isInitialized) screen.onHostStop()
        super.onStop()
    }

    override fun onDestroy() {
        if (::screen.isInitialized) screen.destroy()
        super.onDestroy()
    }

    private companion object {
        const val REQUEST_CAMERA = 1001
    }
}
