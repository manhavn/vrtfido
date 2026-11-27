package androidx.core.content

import android.content.Context
import android.content.Intent

object ContextCompat {
    val requests = mutableListOf<Intent>()
    var failNext = false
    fun startForegroundService(context: Context, intent: Intent) {
        if (failNext) {
            failNext = false
            throw IllegalStateException("FGS restricted")
        }
        requests += intent
    }
}
