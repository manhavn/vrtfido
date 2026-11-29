#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

# Existing remote sync/reconnect cadence is part of the contract. Don't replace the SQLite
# shadow/queue path with a background Android poller.
python3 - <<'PY'
from pathlib import Path
resilient = Path('src/db/resilient.rs').read_text()
service = Path('android/app/src/main/java/com/vrtfido/VrtfidoService.kt').read_text()
activity = Path('android/app/src/main/java/com/vrtfido/MainActivity.kt').read_text()
manifest = Path('android/app/src/main/AndroidManifest.xml').read_text()
assert 'const IDLE_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(300);' in resilient
assert 'Duration::from_secs(30)' in resilient and 'Duration::from_secs(3)' in resilient
assert 'std::thread::spawn' in resilient and 'backend.notify.wait_for' in resilient
assert 'VrtfidoClient.isRunning(this@VrtfidoService)' not in service
assert 'isDaemonRunning()' in service and 'delay(3000)' in service
assert 'updateUI(VrtfidoService.isRunning, VrtfidoService.isStarting, VrtfidoService.lastError)' in activity
assert 'VrtfidoClient.isRunning(this@MainActivity)' not in activity
assert 'ServerSettings.needsSettingsMirror(this)' in activity
assert 'android:foregroundServiceType="specialUse"' in manifest
assert 'android:stopWithTask="false"' in manifest
assert 'android.permission.RECEIVE_BOOT_COMPLETED' in manifest
assert 'android.intent.action.BOOT_COMPLETED' in manifest
assert 'android.intent.action.MY_PACKAGE_REPLACED' in manifest
receiver = Path('android/app/src/main/java/com/vrtfido/BootReceiver.kt').read_text()
assert 'ServerSettings.load(context).daemonRunning' in receiver
assert 'ContextCompat.startForegroundService(' in receiver
assert 'VrtfidoClient' not in receiver
assert 'notification_title_starting' in service
# Notification permission (Android 13+) must never gate the foreground daemon.
# A denied prompt must not trigger a second, late FGS start from the callback.
assert 'val serviceStartRequested = startServiceInForeground()' in activity
assert activity.index('val serviceStartRequested = startServiceInForeground()') < activity.index('requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)')
permission_cb = activity.split('private val requestNotificationPermission =', 1)[1].split('private val statusReceiver', 1)[0]
assert 'startServiceInForeground()' not in permission_cb
assert 'notification_asked' in activity
assert 'private fun refreshForegroundNotification(' in service
assert 'startForeground(NOTIFICATION_ID, buildNotification(binding, starting))' in service
assert '.notify(NOTIFICATION_ID, buildNotification(' not in service
# The first promotion to FGS must remain mandatory, not swallowed as best-effort.
assert service.index('startForeground(NOTIFICATION_ID, buildNotification(binding, starting = !isRunning))') < service.index('startDaemon(binding)')
assert 'versionName = "0.4.2"' in Path('android/app/build.gradle.kts').read_text()
print('PASS: boot restore / silent notification permission / background service / remote DB cadence invariants')
PY

if command -v kotlinc >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  kotlinc \
    android/tests/background-settings/AndroidContextStub.kt \
    android/tests/background-settings/BootReceiverUserManagerStub.kt \
    android/app/src/main/java/com/vrtfido/ServerSettings.kt \
    android/tests/background-settings/ServerSettingsRevisionTest.kt \
    -include-runtime -d "$tmpdir/settings-tests.jar"
  java -jar "$tmpdir/settings-tests.jar"
  kotlinc \
    android/tests/background-settings/AndroidContextStub.kt \
    android/tests/background-settings/BootReceiverContextStub.kt \
    android/tests/background-settings/BootReceiverUserManagerStub.kt \
    android/tests/background-settings/BootReceiverLogStub.kt \
    android/tests/background-settings/BootReceiverForegroundStub.kt \
    android/tests/background-settings/BootReceiverServiceStub.kt \
    android/app/src/main/java/com/vrtfido/ServerSettings.kt \
    android/app/src/main/java/com/vrtfido/BootReceiver.kt \
    android/tests/background-settings/BootReceiverTest.kt \
    -include-runtime -d "$tmpdir/boot-receiver-tests.jar"
  java -jar "$tmpdir/boot-receiver-tests.jar"
else
  echo 'SKIP: Kotlin/JVM test (kotlinc or java missing)'
fi
