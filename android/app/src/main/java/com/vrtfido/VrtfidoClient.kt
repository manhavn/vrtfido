package com.vrtfido

import android.content.Context
import android.net.Uri
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import okio.source
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

data class CandidateAccount(
    val idHex: String,
    val idB64Url: String,
    val rpId: String,
    val userName: String,
    val userDisplayName: String,
    val userIdB64Url: String
)

data class AuthStatus(
    val tokenRequired: Boolean,
    val authenticated: Boolean
)

object VrtfidoClient {
    private fun baseUrl(context: Context) = ServerSettings.load(context).localUrl
    private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

    private val client = OkHttpClient.Builder()
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .build()

    private fun Request.Builder.withAuth(context: Context, tokenOverride: String? = null): Request.Builder {
        val token = (tokenOverride ?: ServerSettings.load(context).apiBearerToken).trim()
        if (token.isNotEmpty()) {
            header("Authorization", "Bearer $token")
        }
        return this
    }

    fun getAuthStatus(context: Context, tokenOverride: String? = null): AuthStatus? {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/auth/status")
            .withAuth(context, tokenOverride)
            .get()
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.string() ?: return null
                val root = JSONObject(body)
                if (!root.optBoolean("success", false)) return null
                val data = root.optJSONObject("data") ?: return null
                AuthStatus(
                    tokenRequired = data.optBoolean("token_required", false),
                    authenticated = data.optBoolean("authenticated", false)
                )
            }
        } catch (_: Exception) {
            null
        }
    }

    fun setApiBearerToken(context: Context, newToken: String): Result<Unit> {
        val payload = JSONObject().put("token", newToken.trim())
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/security/api-token")
            .withAuth(context)
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    return Result.failure(IllegalStateException("HTTP ${resp.code}"))
                }
                val root = JSONObject(body)
                if (root.optBoolean("success", false)) {
                    Result.success(Unit)
                } else {
                    Result.failure(IllegalStateException(root.optString("error", "Failed to save token")))
                }
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun clearApiBearerToken(context: Context): Result<Unit> {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/security/api-token")
            .withAuth(context)
            .delete()
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                val body = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    return Result.failure(IllegalStateException("HTTP ${resp.code}"))
                }
                val root = JSONObject(body)
                if (root.optBoolean("success", false)) {
                    Result.success(Unit)
                } else {
                    Result.failure(IllegalStateException(root.optString("error", "Failed to clear token")))
                }
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun isRunning(context: Context): Boolean {
        return try {
            val req = Request.Builder().url("${baseUrl(context)}/api/health").get().build()
            client.newCall(req).execute().use { resp ->
                resp.isSuccessful
            }
        } catch (_: Exception) {
            false
        }
    }

    /** Queries whether the VrtFido authenticator is enabled, or null if unreachable. */
    fun getAuthenticatorEnabled(context: Context): Boolean? {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/authenticator")
            .withAuth(context)
            .get()
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.string() ?: return null
                val root = JSONObject(body)
                if (!root.optBoolean("success", false)) return null
                val data = root.optJSONObject("data") ?: return null
                if (data.has("enabled")) data.optBoolean("enabled") else null
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Updates the VrtFido authenticator enabled flag and returns the resulting state, or null on error. */
    fun setAuthenticatorEnabled(context: Context, enabled: Boolean): Boolean? {
        val payload = JSONObject().put("enabled", enabled)
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/authenticator")
            .withAuth(context)
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.string() ?: return null
                val root = JSONObject(body)
                if (!root.optBoolean("success", false)) return null
                val data = root.optJSONObject("data") ?: return null
                if (data.has("enabled")) data.optBoolean("enabled") else null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun getCandidates(context: Context, rpId: String, allowCredentials: List<String> = emptyList()): List<CandidateAccount> {
        val json = JSONObject().apply {
            put("rp_id", rpId)
            val arr = JSONArray()
            allowCredentials.forEach { arr.put(it) }
            put("allow_credentials", arr)
        }

        val req = Request.Builder()
            .url("${baseUrl(context)}/api/passkey/candidates")
            .withAuth(context)
            .post(json.toString().toRequestBody(JSON_MEDIA))
            .build()

        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return emptyList()
                val bodyStr = resp.body?.string() ?: return emptyList()
                val root = JSONObject(bodyStr)
                if (!root.optBoolean("success", false)) return emptyList()

                val dataArr = root.optJSONArray("data") ?: return emptyList()
                val list = mutableListOf<CandidateAccount>()
                for (i in 0 until dataArr.length()) {
                    val obj = dataArr.getJSONObject(i)
                    list.add(
                        CandidateAccount(
                            idHex = obj.getString("id"),
                            idB64Url = obj.getString("id_b64url"),
                            rpId = obj.getString("rp_id"),
                            userName = obj.getString("user_name"),
                            userDisplayName = obj.optString("user_display_name", obj.getString("user_name")),
                            userIdB64Url = obj.optString("user_id_b64url", "")
                        )
                    )
                }
                list
            }
        } catch (e: Exception) {
            e.printStackTrace()
            emptyList()
        }
    }

    fun createPasskey(
        context: Context,
        rpId: String,
        rpName: String?,
        userIdB64: String,
        userName: String,
        userDisplayName: String?,
        challengeB64: String?,
        clientDataJsonB64: String?,
        clientDataHashB64: String?,
        userVerification: String = "ANDROID_BIOMETRIC"
    ): JSONObject? {
        val root = JSONObject().apply {
            put("rp", JSONObject().apply {
                put("id", rpId)
                if (!rpName.isNullOrEmpty()) put("name", rpName)
            })
            put("user", JSONObject().apply {
                put("id", userIdB64)
                put("name", userName)
                if (!userDisplayName.isNullOrEmpty()) put("display_name", userDisplayName)
            })
            if (!challengeB64.isNullOrEmpty()) put("challenge", challengeB64)
            if (!clientDataJsonB64.isNullOrEmpty()) put("client_data_json", clientDataJsonB64)
            if (!clientDataHashB64.isNullOrEmpty()) put("client_data_hash", clientDataHashB64)
            put("user_verification", userVerification)
        }

        val req = Request.Builder()
            .url("${baseUrl(context)}/api/passkey/create")
            .withAuth(context)
            .post(root.toString().toRequestBody(JSON_MEDIA))
            .build()

        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val bodyStr = resp.body?.string() ?: return null
                val resObj = JSONObject(bodyStr)
                if (resObj.optBoolean("success", false)) {
                    resObj.optJSONObject("data")
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }
    }

    fun getPasskey(
        context: Context,
        rpId: String,
        credentialId: String?,
        challengeB64: String?,
        clientDataJsonB64: String?,
        clientDataHashB64: String?,
        userVerification: String = "ANDROID_BIOMETRIC"
    ): JSONObject? {
        val root = JSONObject().apply {
            put("rp_id", rpId)
            if (!credentialId.isNullOrEmpty()) put("credential_id", credentialId)
            if (!challengeB64.isNullOrEmpty()) put("challenge", challengeB64)
            if (!clientDataJsonB64.isNullOrEmpty()) put("client_data_json", clientDataJsonB64)
            if (!clientDataHashB64.isNullOrEmpty()) put("client_data_hash", clientDataHashB64)
            put("user_verification", userVerification)
        }

        val req = Request.Builder()
            .url("${baseUrl(context)}/api/passkey/get")
            .withAuth(context)
            .post(root.toString().toRequestBody(JSON_MEDIA))
            .build()

        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val bodyStr = resp.body?.string() ?: return null
                val resObj = JSONObject(bodyStr)
                if (resObj.optBoolean("success", false)) {
                    resObj.optJSONObject("data")
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }
    }

    /** Reads the persisted UI / daemon settings, or null when the daemon is unreachable. */
    fun getSettings(context: Context): JSONObject? {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/settings")
            .withAuth(context)
            .get()
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val body = resp.body?.string() ?: return null
                val root = JSONObject(body)
                if (root.optBoolean("success", false)) root.optJSONObject("data") else null
            }
        } catch (e: Exception) {
            null
        }
    }

    /** Persists the given settings; returns true when the daemon accepted them. */
    fun updateSettings(context: Context, payload: JSONObject): Boolean {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/settings")
            .withAuth(context)
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return false
                val body = resp.body?.string() ?: return false
                JSONObject(body).optBoolean("success", false)
            }
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Writes a full database backup to [target] in the same shape the desktop CLI writes with
     * `--export`, so the file can be moved between Android and Ubuntu in both directions.
     */
    fun exportDatabase(context: Context, target: Uri) {
        val req = Request.Builder()
            .url("${baseUrl(context)}/api/database/export")
            .withAuth(context)
            .get()
            .build()
        client.newCall(req).execute().use { resp ->
            val body = resp.body?.string()
            if (!resp.isSuccessful || body.isNullOrEmpty()) {
                throw IllegalStateException("HTTP ${resp.code}")
            }
            val root = JSONObject(body)
            if (!root.optBoolean("success", false)) {
                throw IllegalStateException(root.optString("error", "HTTP ${resp.code}"))
            }
            val data = root.optJSONObject("data")
                ?: throw IllegalStateException("missing export payload")

            val stream = context.contentResolver.openOutputStream(target)
                ?: throw IllegalStateException("cannot open destination file")
            stream.bufferedWriter().use { it.write(data.toString(2)) }
        }
    }

    /**
     * Imports a backup file produced either by this screen or by the desktop CLI `--export`.
     * The payload is streamed straight from [source] so large backups are never buffered twice.
     */
    fun importDatabase(context: Context, source: Uri): ImportResult {
        val request = Request.Builder()
            .url("${baseUrl(context)}/api/database/import")
            .withAuth(context)
            .post(UriRequestBody(context, source, JSON_MEDIA))
            .build()

        client.newCall(request).execute().use { resp ->
            val body = resp.body?.string()
            if (!resp.isSuccessful || body.isNullOrEmpty()) {
                throw IllegalStateException("HTTP ${resp.code}")
            }
            val root = JSONObject(body)
            if (!root.optBoolean("success", false)) {
                throw IllegalStateException(root.optString("error", "HTTP ${resp.code}"))
            }
            val data = root.optJSONObject("data") ?: JSONObject()
            return ImportResult(
                credentials = data.optInt("credentials_imported"),
                fingerprints = data.optInt("fingerprints_imported"),
                authLogs = data.optInt("auth_logs_imported")
            )
        }
    }

    /** Streams a content-provider file as an HTTP request body. */
    private class UriRequestBody(
        private val context: Context,
        private val uri: Uri,
        private val mediaType: MediaType?
    ) : RequestBody() {
        override fun contentType(): MediaType? = mediaType
        override fun contentLength(): Long = -1L
        override fun writeTo(sink: BufferedSink) {
            val input = context.contentResolver.openInputStream(uri)
                ?: throw IOException("cannot read selected file")
            input.use { sink.writeAll(it.source()) }
        }
    }
}

data class ImportResult(
    val credentials: Int,
    val fingerprints: Int,
    val authLogs: Int
)
