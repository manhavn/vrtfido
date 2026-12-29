//! Lightweight daemon-side tray icon for macOS and Windows.
//!
//! Moving the system tray / menu-bar icon into the `vrtfido` daemon lets the prompt window
//! (`vrtfido-gui-gpui` / `vrtfido-gui`) launch strictly on demand when a WebAuthn verification
//! request arrives, without keeping a GPU/GUI client running while idle.

use crate::autostart;
use crate::db::Db;
use std::sync::Arc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};

const ICON_48_ARGB: &[u8] = include_bytes!("../assets/tray-48.argb");
const ICON_SIZE: u32 = 48;

/// Converts big-endian ARGB32 (`[A, R, G, B]`) pixels to RGBA8888 (`[R, G, B, A]`).
fn argb_to_rgba(argb: &[u8]) -> Vec<u8> {
    let mut rgba = Vec::with_capacity(argb.len());
    for px in argb.chunks_exact(4) {
        rgba.extend_from_slice(&[px[1], px[2], px[3], px[0]]);
    }
    rgba
}

fn format_dashboard_url(host: &str, port: u16) -> String {
    let connect_host = match host {
        "0.0.0.0" | "*" => "127.0.0.1".to_string(),
        "::" | "[::]" => "[::1]".to_string(),
        other if other.contains(':') && !other.starts_with('[') => format!("[{other}]"),
        other => other.to_string(),
    };
    format!("http://{connect_host}:{port}")
}

struct DesktopTray {
    _icon: TrayIcon,
    dashboard: MenuId,
    authenticator: MenuId,
    authenticator_item: CheckMenuItem,
    autostart: MenuId,
    autostart_item: CheckMenuItem,
    quit: MenuId,
    db: Db,
    host: String,
    port: u16,
    shutdown: Arc<tokio::sync::Notify>,
    last_authenticator: bool,
    last_autostart: bool,
}

impl DesktopTray {
    fn build(db: Db, host: String, port: u16, shutdown: Arc<tokio::sync::Notify>) -> Option<Self> {
        let menu = Menu::new();
        let dashboard = MenuItem::new("Dashboard", true, None);
        let initial_auth = crate::web::authenticator_enabled(&db);
        let authenticator_item =
            CheckMenuItem::new("Enable authenticator", true, initial_auth, None);
        let initial_autostart = autostart::is_autostart_enabled();
        let autostart_item =
            CheckMenuItem::new("Start with the system", true, initial_autostart, None);
        let separator = PredefinedMenuItem::separator();
        let quit = MenuItem::new("Quit", true, None);

        let items: [&dyn tray_icon::menu::IsMenuItem; 5] = [
            &dashboard,
            &authenticator_item,
            &autostart_item,
            &separator,
            &quit,
        ];
        if let Err(e) = menu.append_items(&items) {
            eprintln!("[TRAY] Could not build the tray menu: {e}");
            return None;
        }

        let rgba = argb_to_rgba(ICON_48_ARGB);
        let icon = match Icon::from_rgba(rgba, ICON_SIZE, ICON_SIZE) {
            Ok(icon) => icon,
            Err(e) => {
                eprintln!("[TRAY] Could not decode tray icon: {e}");
                return None;
            }
        };

        let tray = match TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon)
            .with_tooltip("VrtFido")
            .with_menu_on_left_click(true)
            .build()
        {
            Ok(tray) => tray,
            Err(e) => {
                eprintln!("[TRAY] Could not create tray icon: {e}");
                return None;
            }
        };

        Some(Self {
            _icon: tray,
            dashboard: dashboard.id().clone(),
            authenticator: authenticator_item.id().clone(),
            authenticator_item,
            autostart: autostart_item.id().clone(),
            autostart_item,
            quit: quit.id().clone(),
            db,
            host,
            port,
            shutdown,
            last_authenticator: initial_auth,
            last_autostart: initial_autostart,
        })
    }

    fn sync_checkmarks(&mut self) {
        let auth = crate::web::authenticator_enabled(&self.db);
        if auth != self.last_authenticator {
            self.last_authenticator = auth;
            self.authenticator_item.set_checked(auth);
        }
        let auto = autostart::is_autostart_enabled();
        if auto != self.last_autostart {
            self.last_autostart = auto;
            self.autostart_item.set_checked(auto);
        }
    }

    fn handle_event(&mut self, event: MenuEvent) {
        if event.id == self.dashboard {
            let url = format_dashboard_url(&self.host, self.port);
            if let Err(e) = open::that(&url) {
                eprintln!("[TRAY] Could not open {url} in a browser: {e}");
            }
        } else if event.id == self.authenticator {
            let next = !crate::web::authenticator_enabled(&self.db);
            match self
                .db
                .set_app_setting("authenticator.enabled", if next { "true" } else { "false" })
            {
                Ok(()) => {
                    self.last_authenticator = next;
                    self.authenticator_item.set_checked(next);
                    println!(
                        "[TRAY] Authenticator {}",
                        if next { "enabled" } else { "disabled" }
                    );
                }
                Err(e) => {
                    eprintln!("[TRAY] Authenticator toggle failed: {e}");
                    let actual = crate::web::authenticator_enabled(&self.db);
                    self.last_authenticator = actual;
                    self.authenticator_item.set_checked(actual);
                }
            }
        } else if event.id == self.autostart {
            let enable = !autostart::is_autostart_enabled();
            match autostart::set_autostart_enabled(enable) {
                Ok(()) => {
                    self.last_autostart = enable;
                    self.autostart_item.set_checked(enable);
                    println!(
                        "[TRAY] Autostart with system {}",
                        if enable { "enabled" } else { "disabled" }
                    );
                }
                Err(e) => {
                    eprintln!(
                        "[TRAY] Could not {} start with the system: {e}",
                        if enable { "enable" } else { "disable" }
                    );
                    let actual = autostart::is_autostart_enabled();
                    self.last_autostart = actual;
                    self.autostart_item.set_checked(actual);
                }
            }
        } else if event.id == self.quit {
            println!("[TRAY] Quit requested from tray menu. Shutting down...");
            self.shutdown.notify_waiters();
        }
    }
}

/// Runs the macOS menu-bar tray event loop on the OS main thread until `stop` becomes true.
#[cfg(target_os = "macos")]
pub fn run_macos_tray(
    db: Db,
    host: String,
    port: u16,
    stop: Arc<AtomicBool>,
    shutdown: Arc<tokio::sync::Notify>,
) {
    use objc2::rc::autoreleasepool;
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy, NSEventMask};
    use objc2_foundation::{MainThreadMarker, NSDate, NSDefaultRunLoopMode};
    use std::time::{Duration, Instant};

    let Some(mtm) = MainThreadMarker::new() else {
        eprintln!("[TRAY] macOS tray must run on the main thread; running without tray icon.");
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(200));
        }
        return;
    };

    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    app.finishLaunching();

    let Some(mut tray) = DesktopTray::build(db, host, port, shutdown) else {
        eprintln!("[TRAY] Running without macOS menu-bar icon.");
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(200));
        }
        return;
    };

    println!("[TRAY] [+] System tray icon registered (menu bar, Accessory mode).");
    let mut last_sync = Instant::now();

    while !stop.load(Ordering::Acquire) {
        autoreleasepool(|_| {
            let until = NSDate::dateWithTimeIntervalSinceNow(0.25);
            if let Some(event) = unsafe {
                app.nextEventMatchingMask_untilDate_inMode_dequeue(
                    NSEventMask::Any,
                    Some(&until),
                    NSDefaultRunLoopMode,
                    true,
                )
            } {
                app.sendEvent(&event);
            }
        });

        while let Ok(event) = MenuEvent::receiver().try_recv() {
            tray.handle_event(event);
        }

        if last_sync.elapsed() >= Duration::from_secs(2) {
            tray.sync_checkmarks();
            last_sync = Instant::now();
        }
    }
}

/// Handle to the Windows notification-area tray thread.
#[cfg(target_os = "windows")]
pub struct WindowsTrayHandle {
    thread_id: u32,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "windows")]
impl WindowsTrayHandle {
    pub fn shutdown(mut self) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_QUIT};

        unsafe {
            PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Spawns the Windows notification-area tray icon on its own lightweight Win32 message-loop thread.
#[cfg(target_os = "windows")]
pub fn spawn_windows_tray(
    db: Db,
    host: String,
    port: u16,
    shutdown: Arc<tokio::sync::Notify>,
) -> Option<WindowsTrayHandle> {
    use std::sync::mpsc;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, KillTimer, PostThreadMessageW, SetTimer, TranslateMessage,
        MSG,
    };

    const WM_TRAY_WAKE: u32 = 0x8001;
    let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u32, ()>>(1);

    let join = std::thread::Builder::new()
        .name("vrtfido-tray".into())
        .spawn(move || {
            let tid = unsafe { GetCurrentThreadId() };
            let Some(mut tray) = DesktopTray::build(db, host, port, shutdown) else {
                let _ = ready_tx.send(Err(()));
                return;
            };

            let (ev_tx, ev_rx) = mpsc::channel();
            MenuEvent::set_event_handler(Some(move |event| {
                let _ = ev_tx.send(event);
                unsafe {
                    PostThreadMessageW(tid, WM_TRAY_WAKE, 0, 0);
                }
            }));

            let _ = ready_tx.send(Ok(tid));
            println!("[TRAY] [+] System tray icon registered (notification area).");

            let timer_id = unsafe { SetTimer(std::ptr::null_mut(), 0, 2_000, None) };
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                while let Ok(event) = ev_rx.try_recv() {
                    tray.handle_event(event);
                }
                tray.sync_checkmarks();
            }

            if timer_id != 0 {
                unsafe {
                    KillTimer(std::ptr::null_mut(), timer_id);
                }
            }
            MenuEvent::set_event_handler::<fn(MenuEvent)>(None);
            drop(tray);
        })
        .ok()?;

    match ready_rx.recv() {
        Ok(Ok(thread_id)) => Some(WindowsTrayHandle {
            thread_id,
            join: Some(join),
        }),
        _ => {
            let _ = join.join();
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argb_to_rgba_converts_channels_and_matches_48x48_asset() {
        let argb = [0xAA, 0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66];
        assert_eq!(
            argb_to_rgba(&argb),
            vec![0x11, 0x22, 0x33, 0xAA, 0x44, 0x55, 0x66, 0xFF]
        );

        let rgba = argb_to_rgba(ICON_48_ARGB);
        assert_eq!(rgba.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
        Icon::from_rgba(rgba, ICON_SIZE, ICON_SIZE).expect("valid 48x48 tray icon");
    }
}
