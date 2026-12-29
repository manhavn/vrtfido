package com.vrtfido

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Runtime configuration for the embedded daemon, mirroring the desktop CLI flags:
 * `--database`/`--db-type`/`--auth-token`, `--debug` and `--unlimited-fps`.
 *
 * Values are cached locally so reopening the app never asks for them again, and the same set is
 * mirrored into the database (through `/api/settings`) so it can be restored on a fresh install or
 * shared with the Web CMS.
 */
data class ServerBinding(
    val host: String,
    val port: Int,
    val database: String,
    val dbType: String,
    val authToken: String,
    val apiBearerToken: String = "",
    val debugMode: Boolean,
    val unlimitedFingerprints: Boolean,
    val language: String = ServerSettings.DEFAULT_LANGUAGE,
    val aaguidProfile: String = "vrtfido",
    /// Last known daemon state, so opening the app restores the previous on/off choice.
    val daemonRunning: Boolean = false,
    /// True once the user confirmed the parameters at least once on this device.
    val configured: Boolean = false
) {
    val localUrl: String
        get() = "http://${if (host == "0.0.0.0") "127.0.0.1" else host}:$port"
}

object ServerSettings {
    private const val PREFS = "vrtfido_server"
    // A revision changes only when the saved daemon configuration changes. Activity recreations,
    // Home/Recents navigation and START_STICKY recovery must not write the same settings to the
    // shadow SQLite queue again: such writes could wake the existing remote sync worker.
    private const val SETTINGS_REVISION = "settings_revision"
    private const val MIRRORED_SETTINGS_REVISION = "mirrored_settings_revision"
    // A native picker change is a one-time override, not a permanent override of Web CMS.
    // Once Rust stores it as aaguid.active, the database becomes the source of truth.
    private const val PENDING_AAGUID_PROFILE = "pending_aaguid_profile"
    private const val API_BEARER_TOKEN = "api_bearer_token"
    private const val PENDING_API_BEARER_TOKEN_SET = "pending_api_bearer_token_set"
    private const val PENDING_API_BEARER_TOKEN = "pending_api_bearer_token"
    // Loopback by default: the Web CMS has no authentication, so reaching it from the LAN is an
    // explicit choice (`0.0.0.0`) rather than something a fresh install is exposed to.
    const val DEFAULT_HOST = "127.0.0.1"
    const val DEFAULT_PORT = 10209
    const val DEFAULT_DATABASE = "authenticator.db"
    const val DEFAULT_LANGUAGE = "en"
    val SUPPORTED_LANGUAGES = listOf("en", "vi")

    fun load(context: Context): ServerBinding {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return ServerBinding(
            host = prefs.getString("host", DEFAULT_HOST) ?: DEFAULT_HOST,
            port = prefs.getInt("port", DEFAULT_PORT),
            database = prefs.getString("database", DEFAULT_DATABASE) ?: DEFAULT_DATABASE,
            dbType = prefs.getString("db_type", "").orEmpty(),
            authToken = prefs.getString("auth_token", "").orEmpty(),
            apiBearerToken = prefs.getString(API_BEARER_TOKEN, "").orEmpty(),
            debugMode = prefs.getBoolean("debug_mode", false),
            unlimitedFingerprints = prefs.getBoolean("unlimited_fingerprints", false),
            language = prefs.getString("language", DEFAULT_LANGUAGE) ?: DEFAULT_LANGUAGE,
            aaguidProfile = (prefs.getString("aaguid_profile", "vrtfido") ?: "vrtfido").let { saved ->
                if (saved == "vrtfido" || validCustomProfile(saved)) saved else "vrtfido"
            },
            daemonRunning = prefs.getBoolean("daemon_running", false),
            configured = prefs.getBoolean("configured", false)
        )
    }

    fun validate(host: String, port: Int, database: String): Boolean =
        host.split('.').let { parts ->
            parts.size == 4 && parts.all { part ->
                val value = part.toIntOrNull()
                part.isNotEmpty() && part.all(Char::isDigit) && value != null &&
                    value in 0..255 && value.toString() == part
            }
        } && port in 1..65535 && database.isNotBlank()

    @Synchronized
    fun save(context: Context, binding: ServerBinding, pendingAaguidProfile: String? = null) {
        require(validate(binding.host, binding.port, binding.database))
        val previous = load(context)
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val parametersChanged = !previous.configured ||
            previous.host != binding.host || previous.port != binding.port ||
            previous.database != binding.database || previous.dbType != binding.dbType ||
            previous.authToken != binding.authToken || previous.debugMode != binding.debugMode ||
            previous.unlimitedFingerprints != binding.unlimitedFingerprints ||
            previous.aaguidProfile != binding.aaguidProfile
        val editor = prefs.edit()
            .putString("host", binding.host)
            .putInt("port", binding.port)
            .putString("database", binding.database)
            .putString("db_type", binding.dbType)
            .putString("auth_token", binding.authToken)
            .putString(API_BEARER_TOKEN, binding.apiBearerToken)
            .putBoolean("debug_mode", binding.debugMode)
            .putBoolean("unlimited_fingerprints", binding.unlimitedFingerprints)
            .putString("language", binding.language)
            .putString("aaguid_profile", binding.aaguidProfile)
            .putBoolean("daemon_running", binding.daemonRunning)
            .putBoolean("configured", binding.configured)
        if (pendingAaguidProfile != null) {
            editor.putString(PENDING_AAGUID_PROFILE, pendingAaguidProfile)
        }
        if (parametersChanged) {
            editor.putLong(SETTINGS_REVISION, prefs.getLong(SETTINGS_REVISION, 0L) + 1L)
        }
        // Persist the user's ON state before the Android service is started/recreated.
        editor.commit()
    }

    fun currentSettingsRevision(context: Context): Long =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getLong(SETTINGS_REVISION, 0L)

    fun needsSettingsMirror(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.getLong(MIRRORED_SETTINGS_REVISION, -1L) !=
            prefs.getLong(SETTINGS_REVISION, 0L)
    }

    @Synchronized
    fun markSettingsMirrored(context: Context, revision: Long) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // An older in-flight request must not mark a newer configuration as mirrored.
        if (prefs.getLong(SETTINGS_REVISION, 0L) == revision) {
            prefs.edit().putLong(MIRRORED_SETTINGS_REVISION, revision).commit()
        }
    }

    /** Change identity only while stopped; queue the explicit choice for the next daemon start.
     * Subsequent starts restore aaguid.active from the database, including Web CMS changes.
     */
    fun saveAaguidProfile(context: Context, profile: String) {
        require(profile == "vrtfido" || customProfiles(context).any { it.second == profile })
        val current = load(context)
        save(context, current.copy(aaguidProfile = profile), pendingAaguidProfile = profile)
    }

    fun pendingAaguidProfile(context: Context): String? {
        val saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(PENDING_AAGUID_PROFILE, null) ?: return null
        return saved.takeIf { it == "vrtfido" || validCustomProfile(it) }
    }

    /** Clear only the request successfully applied by Rust, not a newer selection. */
    @Synchronized
    fun markAaguidProfileApplied(context: Context, profile: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getString(PENDING_AAGUID_PROFILE, null) == profile) {
            prefs.edit().remove(PENDING_AAGUID_PROFILE).commit()
        }
    }

    /** User-owned UUID identities. */
    fun customProfiles(context: Context): List<Pair<String, String>> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString("custom_aaguid_profiles", "[]") ?: "[]"
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { index ->
                val item = array.optJSONObject(index) ?: return@mapNotNull null
                val name = item.optString("name")
                val profile = item.optString("profile")
                if (name.isNotBlank() && validCustomProfile(profile)) name to profile else null
            }
        } catch (_: Exception) { emptyList() }
    }

    fun validCustomProfile(profile: String): Boolean {
        val raw = profile.removePrefix("custom:")
        if (!profile.startsWith("custom:") || raw != raw.lowercase()) return false
        return try {
            val uuid = UUID.fromString(raw)
            uuid.toString() == raw
        } catch (_: IllegalArgumentException) { false }
    }

    fun addCustomProfile(context: Context, name: String, uuid: String): Boolean {
        val profile = "custom:${uuid.trim().lowercase()}"
        val existing = customProfiles(context)
        if (name.isBlank() || name.length > 60 || !validCustomProfile(profile) ||
            existing.any { it.second == profile } || existing.size >= 30) return false
        storeCustomProfiles(context, existing + (name.trim() to profile))
        return true
    }

    fun deleteCustomProfile(context: Context, profile: String) {
        val remaining = customProfiles(context).filterNot { it.second == profile }
        if (load(context).aaguidProfile == profile) saveAaguidProfile(context, "vrtfido")
        storeCustomProfiles(context, remaining)
    }

    private fun storeCustomProfiles(context: Context, profiles: List<Pair<String, String>>) {
        val array = JSONArray()
        profiles.forEach { (name, profile) ->
            array.put(JSONObject().put("name", name).put("profile", profile))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("custom_aaguid_profiles", array.toString()).commit()
    }

    /** Stores only the language, leaving the daemon parameters untouched. */
    fun saveLanguage(context: Context, language: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("language", language)
            .apply()
    }

    /** Stores only the last daemon state, so reopening the app can restore it. */
    fun saveDaemonRunning(context: Context, running: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("daemon_running", running)
            .commit()
    }

    /**
     * Persists the API Bearer token locally and optionally queues a one-time DB sync for the
     * next daemon start (used when changed while stopped). An empty token queued for sync clears
     * the DB token on start.
     */
    @Synchronized
    fun saveApiBearerToken(context: Context, token: String, queueDbSync: Boolean) {
        val clean = token.trim()
        val editor = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(API_BEARER_TOKEN, clean)
        if (queueDbSync) {
            editor.putBoolean(PENDING_API_BEARER_TOKEN_SET, true)
            editor.putString(PENDING_API_BEARER_TOKEN, clean)
        } else {
            editor.remove(PENDING_API_BEARER_TOKEN_SET)
            editor.remove(PENDING_API_BEARER_TOKEN)
        }
        editor.commit()
    }

    fun pendingApiBearerToken(context: Context): String? {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(PENDING_API_BEARER_TOKEN_SET, false)) return null
        return prefs.getString(PENDING_API_BEARER_TOKEN, "") ?: ""
    }

    @Synchronized
    fun markApiBearerTokenApplied(context: Context, token: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getBoolean(PENDING_API_BEARER_TOKEN_SET, false) &&
            (prefs.getString(PENDING_API_BEARER_TOKEN, "") ?: "") == token
        ) {
            prefs.edit()
                .remove(PENDING_API_BEARER_TOKEN_SET)
                .remove(PENDING_API_BEARER_TOKEN)
                .commit()
        }
    }
}
