package ra.app

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

/** Hands one shared picture to the app that the person picks, or a checked update to Android's installer, and nothing else. */
class ShareProvider : ContentProvider() {
    private fun file(u: Uri): File { val n = u.lastPathSegment ?: ""; val f = File(File(context!!.cacheDir, "share"), n); if (!Regex("[a-z0-9-]{1,40}\\.png|update\\.apk").matches(n) || !f.isFile) throw FileNotFoundException(n); return f }
    override fun onCreate() = true
    override fun getType(uri: Uri) = if (uri.lastPathSegment == "update.apk") APK else "image/png"
    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor { if (mode != "r") throw FileNotFoundException("read only"); return ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.MODE_READ_ONLY) }
    override fun query(uri: Uri, columns: Array<String>?, where: String?, args: Array<String>?, order: String?): Cursor {
        val f = file(uri); val k = columns ?: arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return MatrixCursor(k, 1).apply { addRow(k.map { when (it) { OpenableColumns.DISPLAY_NAME -> f.name; OpenableColumns.SIZE -> f.length(); else -> null } }) }
    }
    companion object { const val APK = "application/vnd.android.package-archive" }
    override fun insert(uri: Uri, v: ContentValues?): Uri? = null
    override fun delete(uri: Uri, where: String?, args: Array<String>?) = 0
    override fun update(uri: Uri, v: ContentValues?, where: String?, args: Array<String>?) = 0
}
