//! Shared macOS / Windows tray icon and menu for the prompt-window clients.
//!
//! Both platforms need the main thread and the event loop that the window already owns, which is
//! why the icon lives in the GUI client process instead of the daemon. Linux keeps the daemon-side
//! `ksni` item, so this module is not compiled there.

use crate::gui_api::PromptApi;

/// The tray item and its menu.
pub(crate) struct TrayState {
    /// Dropping this removes the icon, so it has to stay alive for the whole run.
    _icon: tray_icon::TrayIcon,
    /// Menu ids to match incoming clicks against.
    dashboard: tray_icon::menu::MenuId,
    autostart: tray_icon::menu::MenuId,
    authenticator: tray_icon::menu::MenuId,
    authenticator_item: tray_icon::menu::CheckMenuItem,
    quit: tray_icon::menu::MenuId,
    /// Kept to update the checkmark after a toggle.
    autostart_item: tray_icon::menu::CheckMenuItem,
    api: PromptApi,
}

impl TrayState {
    /// The icon shipped next to the binaries in every release archive.
    const ICON_PNG: &'static [u8] = include_bytes!("../extension/icons/icon-32.png");

    /// Builds the tray item. Returns `None` (with the caller logging it) when the platform
    /// refuses the icon - a missing tray must not take the prompt window down with it.
    pub(crate) fn build(api: &PromptApi) -> Option<Self> {
        use tray_icon::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};

        let menu = Menu::new();
        let dashboard = MenuItem::new("Dashboard", true, None);
        // The checkmark reports the real state of the startup entry, so the menu never lies
        // after the entry was changed elsewhere.
        let initial_enabled = api
            .get_autostart()
            .unwrap_or_else(|_| crate::autostart::is_autostart_enabled());
        let autostart = CheckMenuItem::new("Start with the system", true, initial_enabled, None);
        let authenticator = CheckMenuItem::new(
            "Enable authenticator",
            true,
            api.get_authenticator().unwrap_or(false),
            None,
        );
        let quit = MenuItem::new("Quit", true, None);
        let separator = PredefinedMenuItem::separator();
        let items: [&dyn tray_icon::menu::IsMenuItem; 5] =
            [&dashboard, &authenticator, &autostart, &separator, &quit];
        if let Err(e) = menu.append_items(&items) {
            eprintln!("[GUI] Could not build the tray menu: {}", e);
            return None;
        }

        // `tray_icon::Icon` wants raw RGBA, so the PNG is decoded once here.
        let image = image::load_from_memory(Self::ICON_PNG).ok()?.into_rgba8();
        let (width, height) = image.dimensions();
        let icon = tray_icon::Icon::from_rgba(image.into_raw(), width, height).ok()?;

        let tray = tray_icon::TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .with_tooltip("VrtFido")
            // On Windows the window is hidden most of the time, so the menu is the only way to
            // reach the daemon; macOS shows it on a left click by default.
            .with_menu_on_left_click(true)
            .build()
            .ok()?;

        let dashboard_id = dashboard.id().clone();
        let autostart_id = autostart.id().clone();
        let authenticator_id = authenticator.id().clone();
        let quit_id = quit.id().clone();
        Some(Self {
            _icon: tray,
            dashboard: dashboard_id,
            autostart: autostart_id,
            authenticator: authenticator_id,
            authenticator_item: authenticator,
            quit: quit_id,
            autostart_item: autostart,
            api: api.clone(),
        })
    }

    /// Handles every menu click queued since the last pass.
    pub(crate) fn drain_menu(&mut self) {
        while let Ok(event) = tray_icon::menu::MenuEvent::receiver().try_recv() {
            if event.id == self.dashboard {
                let url = self.api.dashboard_url();
                if let Err(e) = open::that(&url) {
                    eprintln!("[GUI] Could not open {} in a browser: {}", url, e);
                }
            } else if event.id == self.authenticator {
                let next = !self.api.get_authenticator().unwrap_or(false);
                if let Err(e) = self.api.set_authenticator(next) {
                    eprintln!("[GUI] Authenticator toggle failed: {e}");
                }
                self.authenticator_item
                    .set_checked(self.api.get_authenticator().unwrap_or(false));
            } else if event.id == self.autostart {
                let enable = !crate::autostart::is_autostart_enabled();
                let toggle_res = self.api.set_autostart(enable).or_else(|e| {
                    eprintln!(
                        "[GUI] Daemon autostart API failed ({}), falling back to local toggle",
                        e
                    );
                    crate::autostart::set_autostart_enabled(enable)
                        .map_err(|io_err| io_err.to_string())
                });
                match toggle_res {
                    Ok(()) => self.autostart_item.set_checked(enable),
                    Err(e) => {
                        eprintln!(
                            "[GUI] Could not {} start with the system: {}",
                            if enable { "enable" } else { "disable" },
                            e
                        );
                        // Re-read the real state so the checkmark never drifts from the entry.
                        self.autostart_item
                            .set_checked(crate::autostart::is_autostart_enabled());
                    }
                }
            } else if event.id == self.quit {
                quit_vrtfido();
            }
        }
    }
}

/// Stops the daemon through its pid file and ends this client.
///
/// The window is a child of the daemon: once the daemon is gone there is nothing left to prompt
/// for, so the client exits too (`main.rs` reaps it either way).
fn quit_vrtfido() -> ! {
    let pid_file = std::env::temp_dir().join("vrtfido.pid");
    if let Ok(text) = std::fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            if crate::platform::process_alive(pid) {
                crate::platform::terminate(pid);
            }
        }
    }
    // The daemon removes the file on its own shutdown path; this covers a daemon that was killed
    // before it could.
    let _ = std::fs::remove_file(&pid_file);
    std::process::exit(0);
}
