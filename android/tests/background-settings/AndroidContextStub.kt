// Lightweight Android preferences stub for compiling the real ServerSettings.kt on a desktop JVM.
// This file is outside app/src and is not part of the shipped Android APK.
package android.content

class Context(private val prefs: MutableMap<String, SharedPreferences> = mutableMapOf()) {
    companion object { const val MODE_PRIVATE = 0 }
    private val userManager = android.os.UserManager()
    fun setUserUnlocked(unlocked: Boolean) { userManager.isUserUnlocked = unlocked }
    @Suppress("UNCHECKED_CAST")
    fun <T> getSystemService(clazz: Class<T>): T? =
        if (clazz.name == "android.os.UserManager") userManager as T else null
    fun getSharedPreferences(name: String, mode: Int): SharedPreferences =
        prefs.getOrPut(name) { SharedPreferences() }
}

class SharedPreferences {
    private val values: MutableMap<String, Any> = mutableMapOf()
    fun getString(key: String, defaultValue: String?): String? = values[key] as? String ?: defaultValue
    fun getInt(key: String, defaultValue: Int): Int = values[key] as? Int ?: defaultValue
    fun getLong(key: String, defaultValue: Long): Long = values[key] as? Long ?: defaultValue
    fun getBoolean(key: String, defaultValue: Boolean): Boolean = values[key] as? Boolean ?: defaultValue
    fun edit(): Editor = Editor()
    inner class Editor {
        private val staged = mutableMapOf<String, Any>()
        fun putString(key: String, value: String?): Editor { if (value != null) staged[key] = value; return this }
        fun putInt(key: String, value: Int): Editor { staged[key] = value; return this }
        fun putLong(key: String, value: Long): Editor { staged[key] = value; return this }
        fun putBoolean(key: String, value: Boolean): Editor { staged[key] = value; return this }
        fun apply() { values.putAll(staged) }
        fun commit(): Boolean { apply(); return true }
    }
}
