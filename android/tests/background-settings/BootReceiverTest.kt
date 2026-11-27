package com.vrtfido

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

fun main() {
    val context = Context()
    val boot = BootReceiver()
    val requests = ContextCompat.requests

    boot.onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
    check(requests.isEmpty()) { "Do not start a previously disabled daemon" }

    ServerSettings.saveDaemonRunning(context, true)
    context.setUserUnlocked(false)
    boot.onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
    check(requests.isEmpty()) { "Do not read encrypted secrets before first unlock" }
    context.setUserUnlocked(true)
    boot.onReceive(context, Intent("android.intent.action.SCREEN_ON"))
    check(requests.isEmpty()) { "Unrelated broadcasts must not launch service" }
    boot.onReceive(context, null)
    check(requests.isEmpty())

    boot.onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
    check(requests.size == 1)
    check(requests.single().action == VrtfidoService.ACTION_START)
    check(requests.single().target == VrtfidoService::class.java)

    boot.onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
    check(requests.size == 2) { "Upgrade should restore a user-enabled daemon" }

    ContextCompat.failNext = true
    boot.onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
    check(requests.size == 2) { "Denied FGS start must not cause a phantom service" }
    check(ServerSettings.load(context).daemonRunning) { "Keep ON preference for later UI retry" }

    ServerSettings.saveDaemonRunning(context, false)
    boot.onReceive(context, Intent(Intent.ACTION_BOOT_COMPLETED))
    boot.onReceive(context, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
    check(requests.size == 2) { "Explicit user STOP must survive reboot/update" }
    println("PASS: boot receiver respects saved ON/OFF, action filtering and denial")
}
