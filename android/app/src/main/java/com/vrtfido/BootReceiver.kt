package com.vrtfido

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.UserManager
import android.util.Log
import androidx.core.content.ContextCompat

/**
 * A Foreground Service's START_STICKY does not survive a device reboot by itself.
 * BOOT_COMPLETED is delivered after the first user unlock, when credential-encrypted
 * preferences, SQLite shadow/queue and database credentials are available.
 *
 * This receiver performs NO HTTP/database operation. The existing ResilientBackend
 * remains the only owner of remote connection retries and snapshot scheduling.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED -> Unit
            else -> return
        }

        // Database credentials and the two local SQLite files use credential-encrypted storage.
        // BOOT_COMPLETED normally arrives after unlock; guard package replacement too.
        if (context.getSystemService(UserManager::class.java)?.isUserUnlocked == false) {
            Log.i(TAG, "Skipping daemon restore until user unlock")
            return
        }
        // Only restore the user's explicit ON choice; never revive an intentionally stopped app.
        if (!ServerSettings.load(context).daemonRunning) return

        try {
            ContextCompat.startForegroundService(
                context,
                Intent(context, VrtfidoService::class.java).apply {
                    action = VrtfidoService.ACTION_START
                }
            )
            Log.i(TAG, "Requested daemon restore after ${intent.action}")
        } catch (e: RuntimeException) {
            // Manufacturer background restrictions may deny the start. Keep the saved ON
            // preference so MainActivity.onResume can retry when the user opens VrtFido.
            Log.e(TAG, "Cannot restore foreground daemon after ${intent.action}", e)
        }
    }

    companion object {
        private const val TAG = "VrtfidoBoot"
    }
}
