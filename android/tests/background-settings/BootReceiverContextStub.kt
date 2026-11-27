package android.content

abstract class BroadcastReceiver {
    abstract fun onReceive(context: Context, intent: Intent?)
}

class Intent {
    companion object {
        const val ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"
        const val ACTION_MY_PACKAGE_REPLACED = "android.intent.action.MY_PACKAGE_REPLACED"
    }

    var action: String? = null
    val target: Class<*>?

    constructor(action: String) {
        this.action = action
        target = null
    }

    constructor(context: Context, target: Class<*>) {
        this.target = target
    }
}
