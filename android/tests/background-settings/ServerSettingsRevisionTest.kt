// Run via: bash android/tests/run-background-invariants.sh (no Android SDK required).
package com.vrtfido

import android.content.Context

fun main() {
    val context = Context()
    check(ServerSettings.needsSettingsMirror(context)) // Older installations get one migration mirror.
    val first = ServerSettings.load(context).copy(
        database = "mongodb://user:secret@db.example.com/app",
        authToken = "token-1",
        daemonRunning = true,
        configured = true,
    )
    ServerSettings.save(context, first)
    val initialRevision = ServerSettings.currentSettingsRevision(context)
    check(initialRevision == 1L)
    check(ServerSettings.needsSettingsMirror(context))
    ServerSettings.markSettingsMirrored(context, initialRevision)
    check(!ServerSettings.needsSettingsMirror(context))

    // These actions mimic opening another app, rotating the screen, and restoring the UI.
    ServerSettings.save(context, first.copy(daemonRunning = false))
    ServerSettings.save(context, first)
    check(ServerSettings.currentSettingsRevision(context) == initialRevision)
    check(!ServerSettings.needsSettingsMirror(context))

    // Changing language has its own explicit write; it is not a reason to mirror the daemon again.
    ServerSettings.saveLanguage(context, "vi")
    check(!ServerSettings.needsSettingsMirror(context))

    // A real change to remote connection credentials should get exactly one mirror.
    ServerSettings.save(context, first.copy(authToken = "token-2"))
    val nextRevision = ServerSettings.currentSettingsRevision(context)
    check(nextRevision == initialRevision + 1L)
    check(ServerSettings.needsSettingsMirror(context))
    ServerSettings.markSettingsMirrored(context, initialRevision) // stale async reply
    check(ServerSettings.needsSettingsMirror(context))
    ServerSettings.markSettingsMirrored(context, nextRevision)
    check(!ServerSettings.needsSettingsMirror(context))

    // All supported database selections must be stable across UI task recreation.
    // Switching backend (or URL) is a real configuration change; merely
    // backgrounding/foregrounding the Activity must not enqueue a new mirror.
    for ((type, spec) in listOf(
        "sqlite" to "authenticator.db",
        "postgresql" to "postgresql://user:pw@host/db",
        "mysql" to "mysql://user:pw@host/db",
        "mariadb" to "mariadb://user:pw@host/db",
        "mongodb" to "mongodb://user:pw@host/db",
        "libsql" to "libsql://example.turso.io",
    )) {
        val selected = ServerSettings.load(context).copy(
            dbType = type, database = spec, daemonRunning = true, configured = true
        )
        ServerSettings.save(context, selected)
        val revision = ServerSettings.currentSettingsRevision(context)
        check(ServerSettings.needsSettingsMirror(context))
        ServerSettings.markSettingsMirrored(context, revision)
        repeat(3) {
            ServerSettings.saveDaemonRunning(context, false)
            ServerSettings.save(context, selected)
            check(ServerSettings.currentSettingsRevision(context) == revision)
            check(!ServerSettings.needsSettingsMirror(context))
        }
    }

    println("PASS: only actual daemon parameter changes trigger a fresh settings mirror")
}
