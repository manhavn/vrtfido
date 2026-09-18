package android.util

object Log {
    fun i(tag: String, message: String): Int = 0
    fun e(tag: String, message: String, error: Throwable): Int = 0
}
