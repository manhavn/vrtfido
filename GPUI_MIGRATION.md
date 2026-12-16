# GPUI migration (VrtFido 0.4.4)

## Phase 1: renderer-independent daemon client (completed)

The HTTP API client and fingerprint enrollment DTOs were extracted from `src/gui.rs` into `src/gui_api.rs`, shared by both `eframe` and GPUI prompt clients.

## Phase 2: GPUI binary & full dialog parity (completed)

- Added feature `gui-gpui` and binary target `vrtfido-gui-gpui` (`src/gui_gpui_main.rs`, `src/gui_gpui.rs`) using `gpui-kit` / `gpui-component` default theme & controls.
- Extracted macOS/Windows tray integration into `src/gui_tray.rs` shared by `gui` and `gui-gpui`.
- Implemented:
  - Dark mode by default, Moon/Sun header toggle button, and persistent per-user theme preference (`$XDG_CONFIG_HOME/vrtfido/gui-theme` / `~/.config/vrtfido/gui-theme`, macOS `Application Support/vrtfido/gui-theme`, Windows `%APPDATA%\vrtfido\gui-theme`)
  - Multi-account selection, Remember-for-session checkbox, and keyboard shortcuts (`Enter`, `Esc`)
  - First-time 6-digit Activation PIN setup (`SETUP`) and normal PIN (`PIN`) / USB Fingerprint (`FINGERPRINT`) approvals
  - 6-stage USB fingerprint enrollment panel (`start_enrollment`, `enrollment_status`, `cancel_enrollment`, 60s watchdog, 2s completion hold)
  - Linux Wayland ephemeral window lifecycle (`remove_window()` on settlement) and macOS/Windows tray event loop support

## Phase 3: GPUI-first daemon launch, fallback, & dual-GUI release packaging (completed)

- `src/main.rs` (`spawn_gui_client`) tries `VRTFIDO_GUI_BIN`, then `vrtfido-gui-gpui`, then falls back automatically to `vrtfido-gui` (`eframe`) if the GPUI binary is missing or exits early (e.g., no Vulkan/GPU surface).
- `src/autostart/mod.rs` (`daemon_binary`) maps both `vrtfido-gui-gpui` and `vrtfido-gui` back to `vrtfido`.
- `build-cross.sh` and `build-mac.sh` build the headless daemon separately and package both `vrtfido-gui-gpui` (primary) and `vrtfido-gui` (`eframe` fallback) into desktop archives. On non-Windows cross-compile hosts without `GPUI_SHADERS_DIR` (precompiled `.cso` files from `fxc.exe`), `build-cross.sh` cleanly falls back to packaging `vrtfido.exe` + `vrtfido-gui.exe`; likewise `aarch64-unknown-linux-gnu` falls back to `vrtfido-gui` unless arm64 `libfreetype`/`libxkbcommon` sysroot libs are present.

## Compatibility gate (remaining before removing `eframe`)

Retain `eframe` (`--features gui`, `vrtfido-gui`) as fallback until `vrtfido-gui-gpui` is tested across the full release matrix (Windows, macOS, Linux X11, and Linux Wayland — Linux Wayland verified locally).
