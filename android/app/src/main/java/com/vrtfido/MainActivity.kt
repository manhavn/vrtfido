package com.vrtfido

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import android.text.InputType
import android.util.Base64
import java.security.SecureRandom
import android.widget.EditText
import android.widget.ImageButton
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.app.NotificationManagerCompat
import androidx.core.os.LocaleListCompat
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.checkbox.MaterialCheckBox
import com.google.android.material.textfield.TextInputLayout
import org.json.JSONObject
import com.google.android.material.materialswitch.MaterialSwitch
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var tvStatus: TextView
    private lateinit var switchService: MaterialSwitch
    private lateinit var switchAuthenticator: MaterialSwitch
    private var authenticatorToggleBusy = false
    private lateinit var editHost: EditText
    private lateinit var editPort: EditText
    private lateinit var editDatabase: EditText
    private lateinit var btnToggleDatabase: ImageButton
    private lateinit var layoutDbType: TextInputLayout
    private lateinit var editDbType: EditText
    /**
     * `--db-type` value written for the current picker row. Seeded from the stored value itself
     * rather than from the canonical row value, so an untouched configuration is saved back
     * byte-identical: the daemon derives its shadow/queue identity from that string and rejects a
     * queue left by a different one ("queue belongs to another primary database").
     */
    private var dbTypeValue: String = ""
    private lateinit var editAuthToken: EditText
    private lateinit var editApiBearerToken: EditText
    private lateinit var btnToggleApiBearerToken: ImageButton
    private lateinit var btnGenerateApiToken: MaterialButton
    private lateinit var btnCopyApiToken: MaterialButton
    private lateinit var btnSaveApiToken: MaterialButton
    private lateinit var btnResetApiToken: MaterialButton
    private lateinit var checkDebug: MaterialCheckBox
    private lateinit var btnLangEn: MaterialButton
    private lateinit var btnLangVi: MaterialButton
    private var currentLanguage: String = ServerSettings.DEFAULT_LANGUAGE
    private var autoStartAttempted = false
    private var settingsPushed = false
    private lateinit var btnOpenWeb: MaterialButton
    private lateinit var btnSettings: MaterialButton
    private lateinit var btnExport: MaterialButton
    private lateinit var btnImport: MaterialButton
    private lateinit var btnBatterySettings: MaterialButton
    private lateinit var tvBatteryStatus: TextView

    private val exportLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> uri?.let { exportDatabase(it) } }

    private val importLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri -> uri?.let { importDatabase(it) } }

    private val activityScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var pollJob: Job? = null
    private var startRequested = false
    private val requestNotificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
            // Notification consent is optional. Update the label, but never start/stop
            // the daemon from this callback: the service was already started.
            updateUI(VrtfidoService.isRunning, VrtfidoService.isStarting, VrtfidoService.lastError)
        }

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            updateUI(VrtfidoService.isRunning, VrtfidoService.isStarting, VrtfidoService.lastError)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatus = findViewById(R.id.tv_status)
        switchService = findViewById(R.id.switch_service)
        switchAuthenticator = findViewById(R.id.switch_authenticator)
        btnOpenWeb = findViewById(R.id.btn_open_web)
        btnSettings = findViewById(R.id.btn_settings)
        btnExport = findViewById(R.id.btn_export)
        btnImport = findViewById(R.id.btn_import)
        editHost = findViewById(R.id.edit_host)
        editPort = findViewById(R.id.edit_port)
        editDatabase = findViewById(R.id.edit_database)
        btnToggleDatabase = findViewById(R.id.btn_toggle_database)
        layoutDbType = findViewById(R.id.layout_db_type)
        editDbType = findViewById(R.id.edit_db_type)
        // The field is read-only, so the whole box is the tap target: the text area as well as the
        // chevron end icon open the picker.
        editDbType.setOnClickListener { showDbTypePicker() }
        layoutDbType.setEndIconOnClickListener { showDbTypePicker() }
        editAuthToken = findViewById(R.id.edit_auth_token)
        editApiBearerToken = findViewById(R.id.edit_api_bearer_token)
        btnToggleApiBearerToken = findViewById(R.id.btn_toggle_api_bearer_token)
        btnGenerateApiToken = findViewById(R.id.btn_generate_api_token)
        btnCopyApiToken = findViewById(R.id.btn_copy_api_token)
        btnSaveApiToken = findViewById(R.id.btn_save_api_token)
        btnResetApiToken = findViewById(R.id.btn_reset_api_token)
        checkDebug = findViewById(R.id.check_debug)
        btnLangEn = findViewById(R.id.btn_lang_en)
        btnLangVi = findViewById(R.id.btn_lang_vi)
        btnBatterySettings = findViewById(R.id.btn_battery_settings)
        tvBatteryStatus = findViewById(R.id.tv_battery_status)
        btnBatterySettings.setOnClickListener {
            showBatterySettingsDialog()
        }
        ServerSettings.load(this).let { binding ->
            editHost.setText(binding.host)
            editPort.setText(binding.port.toString())
            editDatabase.setText(binding.database)
            showDbType(binding.dbType)
            editAuthToken.setText(binding.authToken)
            editApiBearerToken.setText(binding.apiBearerToken)
            checkDebug.isChecked = binding.debugMode
            currentLanguage = binding.language
        }
        renderLanguageButtons()
        // Apply the saved language before the first frame (no-op when it already matches).
        val savedLocale = LocaleListCompat.forLanguageTags(currentLanguage)
        if (AppCompatDelegate.getApplicationLocales() != savedLocale) {
            AppCompatDelegate.setApplicationLocales(savedLocale)
        }

        btnLangEn.setOnClickListener { changeLanguage("en") }
        btnLangVi.setOnClickListener { changeLanguage("vi") }

        btnToggleDatabase.setOnClickListener { toggleDatabaseVisibility() }
        btnToggleApiBearerToken.setOnClickListener { toggleApiBearerTokenVisibility() }
        btnGenerateApiToken.setOnClickListener { generateApiBearerToken() }
        btnCopyApiToken.setOnClickListener { copyApiBearerToken() }
        btnSaveApiToken.setOnClickListener { saveApiBearerToken() }
        btnResetApiToken.setOnClickListener { confirmResetApiBearerToken() }

        switchService.setOnCheckedChangeListener { _, checked -> toggleDaemon(checked) }
        switchAuthenticator.setOnCheckedChangeListener { _, checked -> toggleAuthenticator(checked) }

        btnOpenWeb.setOnClickListener {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(ServerSettings.load(this).localUrl)))
        }

        btnSettings.setOnClickListener {
            openCredentialProviderSettings()
        }
        // Long-press settings to configure the authenticator identity for the next launch.
        btnSettings.setOnLongClickListener {
            showAaguidProfileDialog()
            true
        }

        btnExport.setOnClickListener {
            if (!VrtfidoService.isRunning) {
                toast(getString(R.string.daemon_required))
            } else {
                val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
                exportLauncher.launch(getString(R.string.backup_file_name, stamp))
            }
        }

        btnImport.setOnClickListener {
            if (!VrtfidoService.isRunning) {
                toast(getString(R.string.daemon_required))
            } else {
                importLauncher.launch(arrayOf("application/json", "text/plain", "application/octet-stream"))
            }
        }
    }

    override fun onResume() {
        super.onResume()
        updateBatteryStatus()
        restoreDaemonState()
        val filter = IntentFilter(VrtfidoService.BROADCAST_STATUS)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(statusReceiver, filter)
        }

        startPollingStatus()
    }

    override fun onPause() {
        super.onPause()
        try {
            unregisterReceiver(statusReceiver)
        } catch (_: Exception) {}
        pollJob?.cancel()
    }

    override fun onDestroy() {
        // Cancel UI requests only. The daemon belongs to VrtfidoService, not this Activity,
        // so opening another app / rotating the device never cancels the actual connection.
        activityScope.cancel()
        super.onDestroy()
    }

    /**
     * The database spec embeds credentials (`mongodb://user:pass@host/db`), so it stays masked
     * like a password field and is only revealed on request. The reveal state is deliberately
     * not persisted: every app launch (and every rotation, which recreates the activity) starts
     * masked again, so the string is not left on screen behind the user's back.
     */
    private fun toggleDatabaseVisibility() {
        val visible =
            (editDatabase.inputType and InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) ==
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        val reveal = !visible
        val caret = editDatabase.selectionEnd.coerceAtLeast(0)

        val variation = if (reveal) {
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        } else {
            InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        // Keep TYPE_TEXT_FLAG_NO_SUGGESTIONS: the spec is a URL, so a spell checker or an IME
        // that rewrites the field would corrupt the host or the credentials.
        editDatabase.inputType =
            InputType.TYPE_CLASS_TEXT or variation or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS

        // The icon shows the action the next tap performs.
        btnToggleDatabase.setImageResource(if (reveal) R.drawable.ic_eye_off else R.drawable.ic_eye)
        btnToggleDatabase.contentDescription = getString(
            if (reveal) R.string.database_toggle_hide else R.string.database_toggle_show
        )
        editDatabase.setSelection(caret.coerceAtMost(editDatabase.text.length))
    }

    private fun toggleApiBearerTokenVisibility(forceReveal: Boolean? = null) {
        val visible =
            (editApiBearerToken.inputType and InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) ==
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        val reveal = forceReveal ?: !visible
        val caret = editApiBearerToken.selectionEnd.coerceAtLeast(0)
        val variation = if (reveal) {
            InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        } else {
            InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        editApiBearerToken.inputType =
            InputType.TYPE_CLASS_TEXT or variation or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        btnToggleApiBearerToken.setImageResource(if (reveal) R.drawable.ic_eye_off else R.drawable.ic_eye)
        btnToggleApiBearerToken.contentDescription = getString(
            if (reveal) R.string.api_bearer_token_toggle_hide else R.string.api_bearer_token_toggle_show
        )
        editApiBearerToken.setSelection(caret.coerceAtMost(editApiBearerToken.text.length))
    }

    private fun newRandomBearerToken(): String {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    private fun generateApiBearerToken() {
        val token = newRandomBearerToken()
        editApiBearerToken.setText(token)
        toggleApiBearerTokenVisibility(forceReveal = true)
    }

    private fun confirmResetApiBearerToken() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.api_bearer_token_reset_dialog_title)
            .setMessage(R.string.api_bearer_token_reset_dialog_message)
            .setPositiveButton(R.string.api_bearer_token_reset_confirm) { _, _ ->
                performResetApiBearerToken()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun performResetApiBearerToken() {
        if (!VrtfidoService.isRunning) {
            val newToken = newRandomBearerToken()
            ServerSettings.saveApiBearerToken(this, newToken, queueDbSync = true)
            editApiBearerToken.setText(newToken)
            toggleApiBearerTokenVisibility(forceReveal = true)
            showNewTokenDialog(newToken, appliedImmediately = false)
            return
        }

        btnResetApiToken.isEnabled = false
        activityScope.launch {
            try {
                val nativeResult = withContext(Dispatchers.IO) {
                    VrtfidoService.resetApiBearerTokenInRunningDaemon()
                }
                if (nativeResult.isSuccess) {
                    val newToken = nativeResult.getOrThrow()
                    ServerSettings.saveApiBearerToken(this@MainActivity, newToken, queueDbSync = false)
                    editApiBearerToken.setText(newToken)
                    toggleApiBearerTokenVisibility(forceReveal = true)
                    refreshAuthenticatorSwitch()
                    syncSettingsWithServer(ServerSettings.load(this@MainActivity))
                    showNewTokenDialog(newToken, appliedImmediately = true)
                } else {
                    val err = nativeResult.exceptionOrNull()
                    if (err is UnsatisfiedLinkError) {
                        val fallbackToken = newRandomBearerToken()
                        val httpRes = withContext(Dispatchers.IO) {
                            VrtfidoClient.setApiBearerToken(this@MainActivity, fallbackToken)
                        }
                        val applied = httpRes.isSuccess
                        ServerSettings.saveApiBearerToken(
                            this@MainActivity,
                            fallbackToken,
                            queueDbSync = !applied
                        )
                        editApiBearerToken.setText(fallbackToken)
                        toggleApiBearerTokenVisibility(forceReveal = true)
                        if (applied) {
                            refreshAuthenticatorSwitch()
                            syncSettingsWithServer(ServerSettings.load(this@MainActivity))
                        }
                        showNewTokenDialog(fallbackToken, appliedImmediately = applied)
                    } else {
                        toast(
                            getString(
                                R.string.api_bearer_token_reset_failed,
                                err?.message ?: "error"
                            )
                        )
                    }
                }
            } finally {
                btnResetApiToken.isEnabled = true
            }
        }
    }

    private fun showNewTokenDialog(token: String, appliedImmediately: Boolean) {
        val statusText = getString(
            if (appliedImmediately) R.string.api_bearer_token_reset_result_applied
            else R.string.api_bearer_token_reset_result_pending
        )
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.api_bearer_token_reset_result_title)
            .setMessage("$statusText\n\n$token")
            .setPositiveButton(R.string.api_bearer_token_copy) { _, _ ->
                val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                clipboard.setPrimaryClip(ClipData.newPlainText("VrtFido API Bearer Token", token))
                toast(getString(R.string.api_bearer_token_copied))
            }
            .setNegativeButton(android.R.string.ok, null)
            .show()
    }

    private fun copyApiBearerToken() {
        val token = editApiBearerToken.text.toString().trim()
        if (token.isEmpty()) return
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("VrtFido API Bearer Token", token))
        toast(getString(R.string.api_bearer_token_copied))
    }

    private fun saveApiBearerToken() {
        val token = editApiBearerToken.text.toString().trim()
        if (token.any { it.isISOControl() }) {
            toast(getString(R.string.api_bearer_token_invalid))
            return
        }
        if (!VrtfidoService.isRunning) {
            ServerSettings.saveApiBearerToken(this, token, queueDbSync = true)
            toast(
                getString(
                    if (token.isEmpty()) R.string.api_bearer_token_clear_pending
                    else R.string.api_bearer_token_saved_pending
                )
            )
            return
        }
        btnSaveApiToken.isEnabled = false
        activityScope.launch {
            try {
                if (token.isEmpty()) {
                    val result = withContext(Dispatchers.IO) {
                        VrtfidoClient.clearApiBearerToken(this@MainActivity)
                    }
                    if (result.isSuccess) {
                        ServerSettings.saveApiBearerToken(this@MainActivity, "", queueDbSync = false)
                        toast(getString(R.string.api_bearer_token_cleared))
                    } else {
                        toast(getString(R.string.api_bearer_token_save_failed, result.exceptionOrNull()?.message ?: "error"))
                    }
                } else {
                    val status = withContext(Dispatchers.IO) {
                        VrtfidoClient.getAuthStatus(this@MainActivity, tokenOverride = token)
                    }
                    if (status?.tokenRequired == true && status.authenticated) {
                        ServerSettings.saveApiBearerToken(this@MainActivity, token, queueDbSync = false)
                        refreshAuthenticatorSwitch()
                        syncSettingsWithServer(ServerSettings.load(this@MainActivity))
                        toast(getString(R.string.api_bearer_token_saved))
                    } else {
                        val result = withContext(Dispatchers.IO) {
                            VrtfidoClient.setApiBearerToken(this@MainActivity, token)
                        }
                        if (result.isSuccess) {
                            ServerSettings.saveApiBearerToken(this@MainActivity, token, queueDbSync = false)
                            refreshAuthenticatorSwitch()
                            toast(getString(R.string.api_bearer_token_saved))
                        } else {
                            toast(
                                getString(
                                    R.string.api_bearer_token_save_failed,
                                    result.exceptionOrNull()?.message ?: "error"
                                )
                            )
                        }
                    }
                }
            } finally {
                btnSaveApiToken.isEnabled = true
            }
        }
    }

    /**
     * Shows the row matching [stored] in the field. Aliases the daemon also accepts (`postgres`,
     * `mongo`, `turso`) land on their canonical row, and an unknown value falls back to the first
     * row — the empty value the daemon auto-detects from the spec.
     */
    private fun showDbType(stored: String) {
        dbTypeValue = stored.trim()
        editDbType.setText(getString(DB_TYPE_ROWS[dbTypeRow(dbTypeValue)].second))
    }

    /** Index of the row representing [value], i.e. of its canonical form. */
    private fun dbTypeRow(value: String): Int {
        val canonical = when (value.lowercase()) {
            "postgres" -> "postgresql"
            "mongo" -> "mongodb"
            "turso" -> "libsql"
            else -> value.lowercase()
        }
        return DB_TYPE_ROWS.indexOfFirst { it.first == canonical }.takeIf { it >= 0 } ?: 0
    }

    private fun showAaguidProfileDialog() {
        if (VrtfidoService.isRunning || VrtfidoService.isStarting) {
            toast("Stop the server before changing the AAGUID profile")
            return
        }
        val custom = ServerSettings.customProfiles(this)
        val profiles = listOf("vrtfido") + custom.map { it.second }
        val labels = listOf("VrtFido (own identity)") +
            custom.map { "${it.first} (${it.second.removePrefix("custom:")})" }
        val selected = profiles.indexOf(ServerSettings.load(this).aaguidProfile).coerceAtLeast(0)
        MaterialAlertDialogBuilder(this)
            .setTitle("Authenticator identity")
            .setSingleChoiceItems(labels.toTypedArray(), selected) { dialog, index ->
                ServerSettings.saveAaguidProfile(this, profiles[index])
                toast("Identity saved. Applied on next server start")
                dialog.dismiss()
            }
            .setPositiveButton("Add custom") { _, _ -> showAddCustomAaguidDialog() }
            .setNeutralButton("Manage") { _, _ -> showManageCustomAaguidDialog() }
            .setNegativeButton("Cancel", null).show()
    }

    private fun showAddCustomAaguidDialog() {
        val container = android.widget.LinearLayout(this).apply {
            orientation = android.widget.LinearLayout.VERTICAL
            val pad = (24 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad / 2, pad, 0)
        }
        val name = EditText(this).apply { hint = "Profile name"; setSingleLine(true) }
        val uuid = EditText(this).apply {
            hint = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
            setSingleLine(true)
        }
        container.addView(name)
        container.addView(uuid)
        MaterialAlertDialogBuilder(this)
            .setTitle("Add custom AAGUID")
            .setMessage("Enter a valid 16-byte UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx) for this profile.")
            .setView(container)
            .setPositiveButton("Save") { _, _ ->
                if (ServerSettings.addCustomProfile(this, name.text.toString(), uuid.text.toString())) {
                    toast("Profile added")
                    showAaguidProfileDialog()
                } else {
                    toast("Invalid or duplicate UUID / name")
                    showAddCustomAaguidDialog()
                }
            }
            .setNegativeButton("Cancel", null).show()
    }

    private fun showManageCustomAaguidDialog() {
        val custom = ServerSettings.customProfiles(this)
        if (custom.isEmpty()) {
            toast("No custom profiles saved")
            return
        }
        val labels = custom.map { "Delete ${it.first} (${it.second.removePrefix("custom:")})" }
        MaterialAlertDialogBuilder(this)
            .setTitle("Manage AAGUID profiles")
            .setItems(labels.toTypedArray()) { _, index ->
                val (name, profile) = custom[index]
                MaterialAlertDialogBuilder(this)
                    .setTitle("Delete $name?")
                    .setMessage("Deleting this profile does not delete existing passkeys. The selected identity will reset to VrtFido if necessary.")
                    .setPositiveButton("Delete") { _, _ ->
                        ServerSettings.deleteCustomProfile(this, profile)
                        toast("Profile deleted")
                    }
                    .setNegativeButton("Cancel", null).show()
            }
            .setNegativeButton("Close", null).show()
    }

    /** One-tap backend choice: a single-choice dialog, fully visible wherever the field sits. */
    private fun showDbTypePicker() {
        if (!layoutDbType.isEnabled) return
        val labels = DB_TYPE_ROWS.map { getString(it.second) }
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.db_type_label)
            .setSingleChoiceItems(labels.toTypedArray(), dbTypeRow(dbTypeValue)) { dialog, which ->
                dbTypeValue = DB_TYPE_ROWS[which].first
                editDbType.setText(labels[which])
                dialog.dismiss()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun toggleDaemon(checked: Boolean) {
        val intent = Intent(this, VrtfidoService::class.java)
        if (checked) {
            val host = editHost.text.toString().trim()
            val port = editPort.text.toString().toIntOrNull() ?: 0
            val database = editDatabase.text.toString().trim()
            if (!ServerSettings.validate(host, port, database)) {
                editHost.error = getString(R.string.invalid_bind)
                editDatabase.error = getString(R.string.invalid_database)
                switchService.setOnCheckedChangeListener(null)
                switchService.isChecked = false
                switchService.setOnCheckedChangeListener { _, value -> toggleDaemon(value) }
                return
            }
            val previousBinding = ServerSettings.load(this)
            val apiBearerToken = editApiBearerToken.text.toString().trim()
            val binding = ServerBinding(
                host = host,
                port = port,
                database = database,
                dbType = dbTypeValue,
                authToken = editAuthToken.text.toString().trim(),
                apiBearerToken = apiBearerToken,
                debugMode = checkDebug.isChecked,
                // Kept from the stored configuration: the phone has no USB sensor, so the
                // fingerprint mode is managed from the Web CMS.
                unlimitedFingerprints = previousBinding.unlimitedFingerprints,
                language = currentLanguage,
                aaguidProfile = previousBinding.aaguidProfile,
                daemonRunning = true,
                configured = true
            )
            ServerSettings.save(this, binding)
            if (apiBearerToken != previousBinding.apiBearerToken) {
                ServerSettings.saveApiBearerToken(this, apiBearerToken, queueDbSync = true)
            }
            startRequested = true
            editHost.isEnabled = false
            editPort.isEnabled = false
            // Start the service while the Activity is visible, BEFORE asking for optional
            // notification permission. Android 13+ allows FGS without POST_NOTIFICATIONS;
            // a dismissed/denied dialog must never postpone the listener startup.
            val serviceStartRequested = startServiceInForeground()
            if (serviceStartRequested && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                // Ask at most once; after a refusal the daemon stays silent and the user
                // can enable notifications later from Android's App Info settings.
                val prompts = getSharedPreferences("vrtfido_permission_prompts", Context.MODE_PRIVATE)
                if (!prompts.getBoolean("notification_asked", false)) {
                    prompts.edit().putBoolean("notification_asked", true).apply()
                    requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        } else {
            startRequested = false
            ServerSettings.saveDaemonRunning(this, false)
            stopService(intent)
        }
    }

    private fun startServiceInForeground(): Boolean {
        val intent = Intent(this, VrtfidoService::class.java).apply { action = VrtfidoService.ACTION_START }
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
            true
        } catch (e: RuntimeException) {
            // Android/OEM may reject an FGS start for reasons unrelated to notification consent.
            // Retry when the Activity is opened again; preserve the saved user ON choice.
            startRequested = false
            autoStartAttempted = false
            toast(getString(R.string.service_failed, e.message ?: e.javaClass.simpleName))
            false
        }
    }

    private fun setSwitchAuthenticatorChecked(checked: Boolean) {
        if (switchAuthenticator.isChecked == checked) return
        switchAuthenticator.setOnCheckedChangeListener(null)
        switchAuthenticator.isChecked = checked
        switchAuthenticator.setOnCheckedChangeListener { _, value -> toggleAuthenticator(value) }
    }

    private fun toggleAuthenticator(checked: Boolean) {
        if (!VrtfidoService.isRunning) {
            setSwitchAuthenticatorChecked(!checked)
            toast(getString(R.string.daemon_required))
            return
        }
        authenticatorToggleBusy = true
        switchAuthenticator.isEnabled = false
        activityScope.launch {
            try {
                val updated = withContext(Dispatchers.IO) {
                    VrtfidoClient.setAuthenticatorEnabled(this@MainActivity, checked)
                }
                if (updated != null) {
                    setSwitchAuthenticatorChecked(updated)
                } else {
                    setSwitchAuthenticatorChecked(!checked)
                    toast(getString(R.string.authenticator_toggle_failed))
                }
            } finally {
                authenticatorToggleBusy = false
                val running = VrtfidoService.isRunning
                switchAuthenticator.isEnabled = running
                switchAuthenticator.alpha = if (running) 1.0f else 0.5f
            }
        }
    }

    private fun refreshAuthenticatorSwitch() {
        if (!VrtfidoService.isRunning || authenticatorToggleBusy) return
        activityScope.launch {
            val enabled = withContext(Dispatchers.IO) {
                VrtfidoClient.getAuthenticatorEnabled(this@MainActivity)
            } ?: return@launch
            if (!authenticatorToggleBusy) {
                setSwitchAuthenticatorChecked(enabled)
            }
        }
    }

    private fun startPollingStatus() {
        pollJob?.cancel()
        pollJob = activityScope.launch {
            while (isActive) {
                // Report the SERVICE's native state. A single failed HTTP health request
                // (Doze, OEM throttling, slow DB, network handoff) must not flip the ON switch
                // or erase the user's persisted request to keep the server running.
                updateUI(VrtfidoService.isRunning, VrtfidoService.isStarting, VrtfidoService.lastError)
                if (VrtfidoService.isRunning) {
                    refreshAuthenticatorSwitch()
                }
                delay(2000)
            }
        }
    }

    /** False when the app may not post notifications; the daemon still runs, only silently. */
    private fun notificationsEnabled(): Boolean =
        NotificationManagerCompat.from(this).areNotificationsEnabled()

    private fun updateUI(running: Boolean, starting: Boolean, error: String?) {
        if (running || error != null) startRequested = false
        // Do NOT write daemon_running=false from observation alone. In particular an Activity
        // recreated just before Service.onStartCommand runs would otherwise erase the desired
        // ON state and prevent START_STICKY recovery. Only explicit Stop writes false.
        val pending = starting || startRequested
        val checked = running || pending
        if (switchService.isChecked != checked) {
            switchService.setOnCheckedChangeListener(null)
            switchService.isChecked = checked
            switchService.setOnCheckedChangeListener { _, isChecked -> toggleDaemon(isChecked) }
        }
        editHost.isEnabled = !checked
        editPort.isEnabled = !checked
        editDatabase.isEnabled = !checked
        layoutDbType.isEnabled = !checked
        editAuthToken.isEnabled = !checked
        checkDebug.isEnabled = !checked
        val binding = ServerSettings.load(this)
        btnOpenWeb.text = getString(R.string.open_web_ui, binding.localUrl)
        when {
            running -> {
                tvStatus.text = if (notificationsEnabled()) {
                    getString(R.string.service_running, binding.localUrl)
                } else {
                    getString(R.string.service_running_silent, binding.localUrl)
                }
                tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_green))
            }
            pending -> {
                tvStatus.text = getString(R.string.service_starting, "${binding.host}:${binding.port}")
                tvStatus.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
            }
            error != null -> {
                tvStatus.text = getString(R.string.service_failed, error)
                tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_red))
            }
            else -> {
                tvStatus.text = getString(R.string.service_stopped)
                tvStatus.setTextColor(ContextCompat.getColor(this, R.color.status_red))
            }
        }
        btnOpenWeb.isEnabled = running
        btnOpenWeb.alpha = if (running) 1.0f else 0.5f
        if (running && !settingsPushed) {
            settingsPushed = true
            pushSettingsToServer()
        }
        if (!running) settingsPushed = false
        btnExport.isEnabled = running
        btnImport.isEnabled = running
        btnExport.alpha = if (running) 1.0f else 0.5f
        btnImport.alpha = if (running) 1.0f else 0.5f
        switchAuthenticator.isEnabled = running && !authenticatorToggleBusy
        switchAuthenticator.alpha = if (running) 1.0f else 0.5f
    }

    private fun exportDatabase(target: Uri) {
        activityScope.launch {
            try {
                withContext(Dispatchers.IO) { VrtfidoClient.exportDatabase(this@MainActivity, target) }
                toast(getString(R.string.export_done, target.lastPathSegment ?: "JSON"))
            } catch (e: Exception) {
                toast(getString(R.string.export_failed, e.message ?: e.javaClass.simpleName))
            }
        }
    }

    private fun importDatabase(source: Uri) {
        activityScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    VrtfidoClient.importDatabase(this@MainActivity, source)
                }
                toast(
                    getString(
                        R.string.import_done,
                        result.credentials,
                        result.fingerprints,
                        result.authLogs
                    )
                )
            } catch (e: Exception) {
                toast(getString(R.string.import_failed, e.message ?: e.javaClass.simpleName))
            }
        }
    }

    private fun renderLanguageButtons() {
        val viActive = currentLanguage == "vi"
        btnLangEn.alpha = if (viActive) 0.55f else 1.0f
        btnLangVi.alpha = if (viActive) 1.0f else 0.55f
        btnLangEn.strokeWidth = if (viActive) 1 else 3
        btnLangVi.strokeWidth = if (viActive) 3 else 1
    }

    private fun changeLanguage(language: String) {
        if (!ServerSettings.SUPPORTED_LANGUAGES.contains(language)) return
        val binding = ServerSettings.load(this)
        if (binding.language == language) {
            renderLanguageButtons()
            return
        }
        currentLanguage = language
        ServerSettings.saveLanguage(this, language)
        renderLanguageButtons()
        // Mirror the choice into the database so the Web CMS follows the same language.
        activityScope.launch {
            withContext(Dispatchers.IO) {
                VrtfidoClient.updateSettings(
                    this@MainActivity,
                    JSONObject().put("language", language)
                )
            }
        }
        AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(language))
    }

    /**
     * Restores the daemon exactly as the user left it: if it was ON when the app was closed, it is
     * started again here without asking for the parameters a second time.
     */
    private fun restoreDaemonState() {
        val binding = ServerSettings.load(this)
        currentLanguage = binding.language
        if (binding.daemonRunning && !VrtfidoService.isRunning && !VrtfidoService.isStarting && !autoStartAttempted) {
            autoStartAttempted = true
            startRequested = true
            startServiceInForeground()
            activityScope.launch {
                delay(4000)
                syncSettingsWithServer(ServerSettings.load(this@MainActivity))
            }
            return
        }
        syncSettingsWithServer(binding)
    }

    /** Pulls parameters/language from the database the first time this device opens the app. */
    private fun syncSettingsWithServer(binding: ServerBinding) {
        if (!VrtfidoService.isRunning) return
        activityScope.launch {
            val remote = withContext(Dispatchers.IO) {
                VrtfidoClient.getSettings(this@MainActivity)
            } ?: return@launch

            val remoteLanguage = remote.optString("language", ServerSettings.DEFAULT_LANGUAGE)
            if (remoteLanguage != binding.language && ServerSettings.SUPPORTED_LANGUAGES.contains(remoteLanguage)) {
                currentLanguage = remoteLanguage
                ServerSettings.saveLanguage(this@MainActivity, remoteLanguage)
                renderLanguageButtons()
                AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(remoteLanguage))
                return@launch
            }

            // Only a device that never confirmed its parameters adopts the stored ones.
            if (!binding.configured && remote.has("daemon.host")) {
                val adopted = binding.copy(
                    host = remote.optString("daemon.host", binding.host),
                    port = remote.optInt("daemon.port", binding.port),
                    database = remote.optString("daemon.database", binding.database),
                    dbType = remote.optString("daemon.db_type", binding.dbType),
                    authToken = remote.optString("daemon.auth_token", binding.authToken),
                    debugMode = remote.optString("daemon.debug", "false").toBoolean(),
                    unlimitedFingerprints = remote
                        .optString("daemon.unlimited_fingerprints", "false").toBoolean(),
                    configured = true
                )
                if (!ServerSettings.validate(adopted.host, adopted.port, adopted.database)) return@launch
                ServerSettings.save(this@MainActivity, adopted)
                // This configuration was read from the same database; it is already mirrored.
                ServerSettings.markSettingsMirrored(
                    this@MainActivity, ServerSettings.currentSettingsRevision(this@MainActivity)
                )
                editHost.setText(adopted.host)
                editPort.setText(adopted.port.toString())
                editDatabase.setText(adopted.database)
                showDbType(adopted.dbType)
                editAuthToken.setText(adopted.authToken)
                checkDebug.isChecked = adopted.debugMode
                toast(getString(R.string.settings_restored))
            }
        }
    }

    /** Mirrors the confirmed parameters into the database so a reinstall can restore them. */
    private fun pushSettingsToServer() {
        val binding = ServerSettings.load(this)
        if (!binding.configured || !ServerSettings.needsSettingsMirror(this)) return
        val revision = ServerSettings.currentSettingsRevision(this)
        activityScope.launch {
            withContext(Dispatchers.IO) {
                val daemon = JSONObject()
                    .put("host", binding.host)
                    .put("port", binding.port)
                    .put("database", binding.database)
                    .put("db_type", binding.dbType)
                    .put("auth_token", binding.authToken)
                    .put("debug", binding.debugMode)
                    .put("running", true)
                val accepted = VrtfidoClient.updateSettings(
                    this@MainActivity,
                    JSONObject().put("language", binding.language).put("daemon", daemon)
                )
                if (accepted) {
                    ServerSettings.markSettingsMirrored(this@MainActivity, revision)
                }
            }
        }
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    private fun openCredentialProviderSettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                val intent = Intent(Settings.ACTION_CREDENTIAL_PROVIDER)
                startActivity(intent)
                return
            } catch (_: Exception) {}
        }

        // Fallback for Android settings
        try {
            val intent = Intent(Settings.ACTION_SYNC_SETTINGS)
            startActivity(intent)
        } catch (_: Exception) {
            val intent = Intent(Settings.ACTION_SETTINGS)
            startActivity(intent)
        }
    }

    private fun showBatterySettingsDialog() {
        MaterialAlertDialogBuilder(this)
            .setTitle(R.string.battery_dialog_title)
            .setMessage(R.string.battery_dialog_message)
            .setPositiveButton(R.string.battery_action_whitelist) { _, _ ->
                requestIgnoreBatteryOptimizations()
            }
            .setNeutralButton(R.string.battery_action_app_settings) { _, _ ->
                openAppDetailsSettings()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun updateBatteryStatus() {
        val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
        val exempt = powerManager.isIgnoringBatteryOptimizations(packageName)
        tvBatteryStatus.setText(
            if (exempt) R.string.battery_status_unrestricted
            else R.string.battery_status_restricted
        )
        tvBatteryStatus.setTextColor(ContextCompat.getColor(
            this, if (exempt) R.color.status_green else R.color.text_secondary
        ))
    }

    private fun requestIgnoreBatteryOptimizations() {
        val powerManager = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (powerManager.isIgnoringBatteryOptimizations(packageName)) {
            toast(getString(R.string.battery_status_unrestricted))
            return
        }
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            } catch (_: Exception) {
                openAppDetailsSettings()
            }
        }
    }

    private fun openAppDetailsSettings() {
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {
            Toast.makeText(this, "Could not open settings", Toast.LENGTH_SHORT).show()
        }
    }

    companion object {
        /**
         * DB type picker rows: the value stored as the daemon's `db_type` paired with its label.
         * Row 0 keeps that option empty so the daemon detects the backend from the spec, which is
         * SQLite for a plain file path; every other row is one of the literals `--db-type` accepts.
         */
        private val DB_TYPE_ROWS = listOf(
            "" to R.string.db_type_auto,
            "sqlite" to R.string.db_type_sqlite,
            "postgresql" to R.string.db_type_postgresql,
            "mysql" to R.string.db_type_mysql,
            "mariadb" to R.string.db_type_mariadb,
            "libsql" to R.string.db_type_libsql,
            "mongodb" to R.string.db_type_mongodb
        )
    }
}
