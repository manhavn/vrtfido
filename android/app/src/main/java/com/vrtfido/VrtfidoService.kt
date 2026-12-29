package com.vrtfido

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.IBinder
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

class VrtfidoService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var stopping = false

    companion object {
        const val CHANNEL_ID = "vrtfido_daemon_channel"
        const val NOTIFICATION_ID = 10209
        const val ACTION_START = "com.vrtfido.action.START"
        const val ACTION_STOP = "com.vrtfido.action.STOP"
        const val BROADCAST_STATUS = "com.vrtfido.broadcast.STATUS"
        const val EXTRA_IS_RUNNING = "is_running"
        private const val MAX_NATIVE_RESTARTS = 2

        @Volatile var isRunning: Boolean = false
            private set
        @Volatile var isStarting: Boolean = false
            private set
        @Volatile var lastError: String? = null
            private set

        private val loadError: String? = try {
            // Matches the library target's name in Cargo.toml (`vrtfido_core`); the JNI entry
            // points themselves are derived from this class's name and do not change with it.
            System.loadLibrary("vrtfido_core")
            null
        } catch (e: UnsatisfiedLinkError) {
            e.message ?: "Could not load native library"
        }

        @JvmStatic
        private external fun startVrtfidoDaemon(optionsJson: String): String?
        @JvmStatic
        private external fun stopVrtfidoDaemon()
        @JvmStatic
        private external fun isDaemonRunning(): Boolean
        @JvmStatic
        private external fun resetApiBearerTokenNative(): String?

        fun resetApiBearerTokenInRunningDaemon(): Result<String> {
            if (loadError != null) return Result.failure(IllegalStateException("Native library: $loadError"))
            if (!isRunning) return Result.failure(IllegalStateException("Daemon is not running"))
            return try {
                val raw = resetApiBearerTokenNative()
                    ?: return Result.failure(IllegalStateException("Empty native response"))
                val json = JSONObject(raw)
                val token = json.optString("token", "")
                if (token.isNotEmpty()) {
                    Result.success(token)
                } else {
                    Result.failure(IllegalStateException(json.optString("error", "Reset failed")))
                }
            } catch (e: UnsatisfiedLinkError) {
                Result.failure(e)
            } catch (e: Exception) {
                Result.failure(e)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }
    private fun acquireWakeLock() {
        if (wakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vrtfido:daemon")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseWakeLock() {
        try {
            wakeLock?.let {
                if (it.isHeld) it.release()
            }
        } catch (_: Exception) {}
        wakeLock = null
    }


    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            // The notification's Stop action must also clear the remembered ON choice.
            // Otherwise opening the Activity would silently bring the server back.
            ServerSettings.saveDaemonRunning(this, false)
            stopSelf()
            return START_NOT_STICKY
        }
        // START_STICKY may recreate us with a null Intent after process death. Respect the
        // user's last explicit ON/OFF choice; never resurrect a server that was switched off.
        val binding = ServerSettings.load(this)
        if (!binding.daemonRunning) {
            stopSelf()
            return START_NOT_STICKY
        }
        stopping = false
        // Called promptly, before any native/database I/O: Android requires a newly started
        // foreground service to post its notification within a few seconds.
        startForeground(NOTIFICATION_ID, buildNotification(binding, starting = !isRunning))
        startDaemon(binding)
        return START_STICKY
    }

    private fun startDaemon(binding: ServerBinding) {
        if (isRunning || isStarting) return
        isStarting = true
        lastError = null
        // Keep CPU work running while the screen is off. This is deliberately held only
        // while the user has the daemon enabled; stopDaemon releases it unconditionally.
        acquireWakeLock()
        broadcastStatus(false)

        serviceScope.launch {
            try {
                check(loadError == null) { "Native library: $loadError" }
                for (attempt in 0..MAX_NATIVE_RESTARTS) {
                    if (!isActive || stopping) return@launch
                    if (attempt > 0) delay(1500L * attempt)

                    // Rebuild options for every native restart. A previous successful start
                    // consumed the one-time picker override; a later crash must not replay it
                    // over an AAGUID selected in Web CMS during that session.
                    val pendingAaguidProfile = ServerSettings.pendingAaguidProfile(this@VrtfidoService)
                    val pendingApiToken = ServerSettings.pendingApiBearerToken(this@VrtfidoService)
                    val options = daemonOptionsJson(binding, pendingAaguidProfile, pendingApiToken)
                    val error = startVrtfidoDaemon(options)
                    // JNI startup can block while the Service is being stopped. If that
                    // happened, close the newly created native daemon instead of leaking it.
                    if (!isActive || stopping) {
                        if (error == null) stopVrtfidoDaemon()
                        return@launch
                    }
                    check(error == null) { error ?: "Unknown native startup error" }
                    // JNI returns only once the Rust HTTP listener is bound. A transient
                    // localhost HTTP probe is NOT proof that the daemon has stopped, especially
                    // with OEM background-network throttling / a sleeping display.
                    check(isDaemonRunning()) { getString(R.string.server_stopped_unexpectedly) }
                    // JNI persisted this explicit Android picker selection to aaguid.active.
                    // Do not send it again on the next boot: Web CMS may have switched profiles.
                    if (pendingAaguidProfile != null) {
                        ServerSettings.markAaguidProfileApplied(this@VrtfidoService, pendingAaguidProfile)
                    }
                    if (pendingApiToken != null) {
                        ServerSettings.markApiBearerTokenApplied(this@VrtfidoService, pendingApiToken)
                    }

                    isRunning = true
                    isStarting = false
                    lastError = null
                    refreshForegroundNotification(binding, starting = false)
                    broadcastStatus(true)

                    while (isActive && !stopping) {
                        delay(3000)
                        if (!isDaemonRunning()) break
                    }
                    if (!isActive || stopping) return@launch

                    // An actual native-thread exit (not an HTTP timeout) is the only reason
                    // to restart. Retry a bounded number of times to avoid a crash loop.
                    isRunning = false
                    isStarting = true
                    lastError = getString(R.string.server_stopped_unexpectedly)
                    broadcastStatus(false)
                    refreshForegroundNotification(binding, starting = true)
                }
                error(getString(R.string.server_stopped_unexpectedly))
            } catch (_: CancellationException) {
                return@launch
            } catch (e: Exception) {
                lastError = e.message ?: e.javaClass.simpleName
                Log.e("VrtfidoService", "Failed to start dashboard", e)
            } catch (e: LinkageError) {
                lastError = e.message ?: "Native library error"
                Log.e("VrtfidoService", "Failed to load dashboard", e)
            } finally {
                if (!isRunning) {
                    isStarting = false
                    releaseWakeLock()
                    broadcastStatus(false)
                    if (!stopping) stopSelf()
                }
            }
        }
    }

    /**
     * The local SQLite files live under the app's private files directory, even when a bare
     * sqlite:/libsql: spec is supplied. Sidecars stay private if a user chooses an external
     * absolute primary path; they are never placed in public storage by default.
     */
    private fun daemonOptionsJson(
        binding: ServerBinding,
        pendingAaguidProfile: String?,
        pendingApiToken: String?
    ): String {
        val spec = binding.database.trim()
        val localPrefix = when {
            spec.startsWith("sqlite:") -> "sqlite:"
            spec.startsWith("libsql:") && !spec.startsWith("libsql://") -> "libsql:"
            else -> ""
        }
        val localSpec = spec.removePrefix(localPrefix)
        val isLocal = !spec.contains("://") && !spec.startsWith("file:") &&
            binding.dbType.trim().lowercase() !in setOf("postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongo")
        val localPath = localSpec.ifEmpty { "authenticator.db" }
        val database = if (isLocal && !localPath.startsWith("/") && localPath != ":memory:") {
            "$localPrefix${File(filesDir, localPath).canonicalPath}"
        } else {
            spec
        }

        val privateDir = filesDir.canonicalFile
        val primaryFile = if (isLocal && localPath != ":memory:") {
            File(localPath).let { if (it.isAbsolute) it else File(privateDir, it.path) }.canonicalFile
        } else {
            null
        }
        val privatePrimary = primaryFile?.parentFile?.takeIf { parent ->
            parent == privateDir || parent.toPath().startsWith(privateDir.toPath())
        }
        // Different remote (or externally located) primaries must not share an offline queue.
        // Hashing the spec gives stable filenames without exposing URL credentials in a filename.
        //
        // A local primary gets its own sidecar pair per chosen type as well, because the daemon
        // binds its shadow and queue to (db_type, spec) and refuses to open a queue that a
        // different binding left behind ("queue belongs to another primary database"). The default
        // empty value keeps the plain `<primary>.shadow.db` / `<primary>.queue.db` names, so an
        // existing install keeps the pair it already has, and the picker's one-tap type changes
        // switch to a pair of their own instead of bricking the daemon.
        val typeTag = binding.dbType.trim().lowercase().filter { it.isLetterOrDigit() }
        val stem = if (privatePrimary != null) {
            val base = primaryFile.name.removeSuffix(".db").ifEmpty { "authenticator" }
            if (typeTag.isEmpty()) base else "$base-$typeTag"
        } else {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest("${binding.dbType.trim()}:$database".toByteArray(Charsets.UTF_8))
                .take(12)
                .joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
            "primary-$digest"
        }
        val sidecarDir = privatePrimary ?: privateDir
        val shadowDb = File(sidecarDir, "$stem.shadow.db").absolutePath
        val queueDb = File(sidecarDir, "$stem.queue.db").absolutePath

        return JSONObject().apply {
            put("database", database)
            put("host", binding.host)
            put("port", binding.port)
            put("shadow_db", shadowDb)
            put("queue_db", queueDb)
            if (binding.dbType.isNotBlank()) put("db_type", binding.dbType.trim())
            if (binding.authToken.isNotBlank()) put("auth_token", binding.authToken.trim())
            if (pendingApiToken != null) put("api_bearer_token", pendingApiToken)
            // Omitting the override lets Rust restore the last Web CMS selection from DB.
            // Only a fresh native picker choice should supersede that selection once.
            if (pendingAaguidProfile != null) put("aaguid_profile", pendingAaguidProfile)
            // Upgrade compatibility: use the old Android selection only if the database
            // has never stored an identity. It must not override a Web CMS choice.
            put("aaguid_profile_fallback", binding.aaguidProfile)
            put("debug_mode", binding.debugMode)
            put("unlimited_fingerprints", binding.unlimitedFingerprints)
        }.toString()
    }

    private fun stopDaemon() {
        stopping = true
        releaseWakeLock()
        isRunning = false
        isStarting = false
        serviceScope.cancel()
        if (loadError == null) {
            try {
                stopVrtfidoDaemon()
            } catch (e: LinkageError) {
                Log.e("VrtfidoService", "Failed to stop native server", e)
            }
        }
        broadcastStatus(false)
    }

    private fun broadcastStatus(running: Boolean) {
        val intent = Intent(BROADCAST_STATUS).apply {
            putExtra(EXTRA_IS_RUNNING, running)
            setPackage(packageName)
        }
        sendBroadcast(intent)
    }

    /**
     * Re-issue the foreground-service notification through the FGS API, not the ordinary
     * NotificationManager.notify() API. On Android 13+, users may deny POST_NOTIFICATIONS
     * without revoking the right to run an FGS. A notification update is best-effort: an
     * OEM notification failure must never abort the Rust server/reconnect watchdog.
     * The initial startForeground() in onStartCommand is still mandatory and not swallowed.
     */
    private fun refreshForegroundNotification(binding: ServerBinding, starting: Boolean) {
        try {
            startForeground(NOTIFICATION_ID, buildNotification(binding, starting))
        } catch (e: RuntimeException) {
            Log.w("VrtfidoService", "Could not refresh FGS notification; daemon stays active", e)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.notification_text)
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(binding: ServerBinding, starting: Boolean): Notification {
        val openWebIntent = Intent(Intent.ACTION_VIEW, Uri.parse(binding.localUrl))
        val openWebPendingIntent = PendingIntent.getActivity(
            this, 0, openWebIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val mainIntent = Intent(this, MainActivity::class.java)
        val mainPendingIntent = PendingIntent.getActivity(
            this, 1, mainIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = Intent(this, VrtfidoService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this, 2, stopIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val address = "http://${binding.host}:${binding.port}"
        val message = getString(
            if (starting) R.string.notification_starting else R.string.notification_running,
            address
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            // The service is not ready just because Android has created a notification.
            // Only the JNI listener-ready signal promotes this text to "running".
            .setContentTitle(getString(
                if (starting) R.string.notification_title_starting else R.string.notification_title
            ))
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$message • ${binding.localUrl}"))
            // The key from the app logo: the status bar tints whatever alpha it
            // gets, and the stock padlock would be Android's icon, not ours.
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(mainPendingIntent)
            .addAction(android.R.drawable.ic_menu_view,
                getString(R.string.open_web_ui, binding.localUrl), openWebPendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel,
                getString(R.string.notification_action_stop), stopPendingIntent)
            .setOngoing(true)
            .setAutoCancel(false)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Removing the Activity from Recents is NOT an explicit Stop action. The foreground
        // Service (stopWithTask=false) keeps listening and syncing independently of the UI.
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        stopDaemon()
        releaseWakeLock()
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
