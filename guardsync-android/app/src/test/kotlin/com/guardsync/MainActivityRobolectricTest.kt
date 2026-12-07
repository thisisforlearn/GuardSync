package com.guardsync

import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.TextView
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner

/** Proves Robolectric + Android resources are wired and the activity renders the real screen. */
@RunWith(RobolectricTestRunner::class)
class MainActivityRobolectricTest {

    @Test
    fun activityRendersSecurePairingScreen() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            // L13: secret-derived UI must never reach screenshots or the recents preview.
            assertTrue(
                (activity.window.attributes.flags and
                    WindowManager.LayoutParams.FLAG_SECURE) != 0,
            )
            val texts = collectTexts(activity.window.decorView)
            assertTrue(texts.contains(activity.getString(R.string.screen_title)))
            assertTrue(texts.contains(activity.getString(R.string.pairing_hint)))
        } finally {
            controller.pause().stop().destroy()
        }
    }

    private fun collectTexts(root: View): List<String> {
        val texts = ArrayList<String>()
        fun visit(view: View) {
            if (view is TextView) texts.add(view.text.toString())
            if (view is ViewGroup) {
                for (i in 0 until view.childCount) visit(view.getChildAt(i))
            }
        }
        visit(root)
        return texts
    }
}
