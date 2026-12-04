package com.guardsync

import android.app.Activity
import android.os.Bundle
import android.view.View
import android.widget.TextView

/**
 * GuardSync Android entry point.
 * Own AES-256 + signed pairing layer on Syncthing-Fork; no secrets logged; no cleartext.
 * (Rust `guardsync` core integration + full Syncthing-Fork fork are separate; not claimed here.)
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this).apply {
            text = getString(R.string.app_name)
            setPadding(48, 48, 48, 48)
            visibility = View.VISIBLE
        }
        setContentView(view)
    }
}
