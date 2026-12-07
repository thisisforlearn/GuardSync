package com.guardsync.qr

import android.graphics.Bitmap
import android.graphics.Color

/**
 * Render a [QrMatrix] to an Android [Bitmap]. No secrets; pure pixels. No logging.
 *
 * @param scale pixels per module (>=1).
 * @param border quiet-zone width in modules (QR spec recommends 4).
 * @param darkColor module color; @param lightColor background color.
 */
fun QrMatrix.toBitmap(
    scale: Int = 8,
    border: Int = 4,
    darkColor: Int = Color.BLACK,
    lightColor: Int = Color.WHITE,
): Bitmap {
    require(scale >= 1) { "scale >= 1" }
    require(border >= 0) { "border >= 0" }
    val dim = (size + border * 2) * scale
    val bmp = Bitmap.createBitmap(dim, dim, Bitmap.Config.ARGB_8888)
    bmp.eraseColor(lightColor)
    val row = IntArray(dim)
    // x -> module column is the same for every row: compute the division once per pixel.
    val moduleX = IntArray(dim) { x -> x / scale - border }
    for (y in 0 until dim) {
        val my = y / scale - border
        if (my < 0 || my >= size) continue // quiet zone already filled by eraseColor
        for (x in 0 until dim) {
            val mx = moduleX[x]
            row[x] = if (mx in 0 until size && isDark(mx, my)) darkColor else lightColor
        }
        bmp.setPixels(row, 0, dim, 0, y, dim, 1)
    }
    return bmp
}
