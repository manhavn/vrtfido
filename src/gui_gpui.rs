//! `vrtfido-gui-gpui`: the VrtFido prompt window rendered with GPUI and `gpui-component`.
//!
//! Uses `gpui-kit` / `gpui-component`'s default theme and controls, supports interactive Dark/Light
//! mode switching, first-time Activation PIN setup, 6-stage USB fingerprint enrollment, and shares
//! [`crate::gui_api::PromptApi`] (and [`crate::gui_tray::TrayState`] on macOS/Windows).

use crate::gui_api::{EnrollProgress, PromptApi};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::gui_tray::TrayState;
use crate::security::{PendingAccountOption, PendingPrompt};
use gpui_kit::assets::{icon_assets, IconName as AllIconName};
use gpui_kit::component::alert::Alert;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::progress::Progress;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::separator::Separator;
use gpui_kit::component::tag::Tag;
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _,
    StyledExt as _, Theme, ThemeMode,
};
use gpui_kit::{
    div, prelude::*, px, size, AnyWindowHandle, App, AssetSource, Bounds, Context, Entity,
    FocusHandle, KeyDownEvent, QuitMode, SharedString, Subscription, TitlebarOptions, Window,
    WindowBounds, WindowOptions,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const POLL_TICK: Duration = Duration::from_millis(200);
const IDLE_TICKS: u32 = 5;
const IDLE_POLL: Duration = POLL_TICK.saturating_mul(IDLE_TICKS);
const UNREACHABLE_POLL_LIMIT: u32 = 10;
const ENROLL_ABANDON: Duration = Duration::from_secs(60);
const ENROLL_NOTICE_HOLD: Duration = Duration::from_secs(2);

const WINDOW_WIDTH: f32 = 460.0;
const WINDOW_HEIGHT: f32 = 580.0;

const ESCAPE_REASON: &str = "Dismissed via Escape";
const CLOSE_REASON: &str = "Window closed by the user";
const REJECT_REASON: &str = "Rejected in the VrtFido prompt window";

const SECURITY_WARNING: &str = "⚠️ SECURITY WARNING — THIS APP IS FOR SECURITY PROFESSIONALS ONLY AND IS NOT FOR GENERAL USE. Using it or granting it permissions can get every account it stores stolen, permanently and unrecoverably. Delete it now and move to a trusted password manager. We accept no responsibility if your accounts are stolen.";

icon_assets!(ExtraIcons, [ShieldCheck, KeyRound, LockKeyhole]);

struct VrtFidoAssets;

impl AssetSource for VrtFidoAssets {
    fn load(&self, path: &str) -> gpui_kit::Result<Option<Cow<'static, [u8]>>> {
        if let Some(bytes) = ExtraIcons.load(path)? {
            return Ok(Some(bytes));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> gpui_kit::Result<Vec<SharedString>> {
        let mut items = ExtraIcons.list(path)?;
        items.extend(gpui_kit::assets::Assets.list(path)?);
        Ok(items)
    }
}

/// Runs the GPUI prompt client until the daemon disappears, the user quits via the tray,
/// or (when `once` is true) the active verification prompt settles.
pub fn run(host: &str, port: u16, tray: bool, once: bool) -> i32 {
    let api = PromptApi::new(host, port);

    if let Err(reason) = api.probe() {
        eprintln!("[GUI] Cannot reach the VrtFido daemon API: {}", reason);
        eprintln!(
            "[GUI] The prompt window needs the daemon at {}; continuing without a window.",
            api.dashboard_url()
        );
        return 1;
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = tray;
        if !has_display() {
            eprintln!(
                "[GUI] No display found (neither WAYLAND_DISPLAY nor DISPLAY is set); continuing without a window."
            );
            return 1;
        }
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let effective_tray = tray && !once;

    // In on-demand (`--once`) mode, verify there is actually a prompt pending right now before
    // spinning up the GPU stack; if it already settled, exit 0 cleanly.
    let first_prompt = if once {
        match api.pending() {
            Ok(Some(prompt)) => Some(prompt),
            Ok(None) => return 0,
            Err(reason) => {
                eprintln!("[GUI] Cannot reach the VrtFido daemon API: {}", reason);
                return 1;
            }
        }
    } else {
        // On Linux the daemon owns the `ksni` tray, so wait over plain HTTP until a prompt arrives
        // before spinning up the GPU stack. On macOS/Windows with tray enabled, start the event
        // loop immediately so the tray icon stays responsive while idle.
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        match wait_for_prompt(&api) {
            Some(prompt) => Some(prompt),
            None => return 0,
        }

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        if effective_tray {
            None
        } else {
            match wait_for_prompt(&api) {
                Some(prompt) => Some(prompt),
                None => return 0,
            }
        }
    };

    let initial_prompt = Rc::new(RefCell::new(first_prompt));
    let api_for_app = api.clone();

    #[allow(unused_mut)]
    let mut app = gpui_kit::application()
        .with_quit_mode(QuitMode::Explicit)
        .with_assets(VrtFidoAssets);
    // Keep the prompt client out of the macOS Dock and Cmd+Tab switcher.
    #[cfg(target_os = "macos")]
    {
        app = app.with_windowing(gpui_kit::WindowingRequest::Headless);
    }

    app.run(move |cx| {
        gpui_kit::init(cx);
        let first = initial_prompt.borrow_mut().take();

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let tray_state = if effective_tray {
            TrayState::build(&api_for_app)
        } else {
            None
        };

        let state = Rc::new(RefCell::new(CoordinatorState {
            active: None,
            unreachable_polls: 0,
            theme_mode: Rc::new(RefCell::new(load_saved_theme_mode())),
            once,
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            tray: tray_state,
        }));

        if let Some(prompt) = first {
            open_prompt_window(&api_for_app, prompt, &state, cx);
        }

        let api_poll = api_for_app.clone();
        let state_poll = state.clone();
        cx.spawn(async move |cx| loop {
            let (has_window, enroll_active) = {
                let st = state_poll.borrow();
                let has_win = st.active.is_some();
                let enrolling = st
                    .active
                    .as_ref()
                    .and_then(|a| {
                        let _ = a;
                        Some(false)
                    })
                    .unwrap_or(false);
                (has_win, enrolling)
            };
            let _ = enroll_active;
            let interval = if has_window { POLL_TICK } else { IDLE_POLL };
            cx.background_executor().timer(interval).await;

            let api_req = api_poll.clone();
            let (pending_res, enroll_res) = cx
                .background_executor()
                .spawn(async move {
                    let pending = api_req.pending();
                    (pending, None::<Result<EnrollProgress, String>>)
                })
                .await;
            let _ = enroll_res;

            let poll_enroll_now = cx.update(|cx| {
                #[cfg(any(target_os = "macos", target_os = "windows"))]
                if let Some(tray_item) = state_poll.borrow_mut().tray.as_mut() {
                    tray_item.drain_menu();
                }

                if let Some(active) = state_poll.borrow().active.as_ref() {
                    active.view.read(cx).should_poll_enrollment()
                } else {
                    false
                }
            });

            let enroll_status = if poll_enroll_now {
                let api_e = api_poll.clone();
                Some(
                    cx.background_executor()
                        .spawn(async move { api_e.enrollment_status() })
                        .await,
                )
            } else {
                None
            };

            let stop = cx.update(|cx| {
                if let Some(status_res) = enroll_status {
                    if let Some(active) = state_poll.borrow().active.as_ref() {
                        let _ = active.window.update(cx, |_, _, cx| {
                            active.view.update(cx, |v, cx| {
                                v.apply_enrollment_status(status_res, cx);
                            });
                        });
                    }
                }

                match pending_res {
                    Ok(Some(prompt)) => {
                        state_poll.borrow_mut().unreachable_polls = 0;
                        let existing = state_poll
                            .borrow()
                            .active
                            .as_ref()
                            .map(|a| (a.window, a.view.clone()));
                        if let Some((window, view)) = existing {
                            let updated = window.update(cx, |_, window, cx| {
                                view.update(cx, |v, cx| v.sync_prompt(prompt.clone(), window, cx));
                            });
                            if updated.is_err() {
                                state_poll.borrow_mut().active = None;
                                open_prompt_window(&api_poll, prompt, &state_poll, cx);
                            }
                        } else {
                            open_prompt_window(&api_poll, prompt, &state_poll, cx);
                        }
                    }
                    Ok(None) => {
                        state_poll.borrow_mut().unreachable_polls = 0;
                        if let Some(active) = state_poll.borrow_mut().active.take() {
                            let _ = active.window.update(cx, |_, window, cx| {
                                active.view.update(cx, |v, _| v.settled = true);
                                window.remove_window();
                            });
                        }
                        if state_poll.borrow().once {
                            cx.quit();
                            return true;
                        }
                    }
                    Err(reason) => {
                        let count = {
                            let mut st = state_poll.borrow_mut();
                            st.unreachable_polls += 1;
                            st.unreachable_polls
                        };
                        if count >= UNREACHABLE_POLL_LIMIT {
                            eprintln!(
                                "[GUI] Daemon unreachable ({}); closing the prompt client.",
                                reason
                            );
                            if let Some(active) = state_poll.borrow_mut().active.take() {
                                let _ = active.window.update(cx, |_, window, cx| {
                                    active.view.update(cx, |v, _| v.settled = true);
                                    window.remove_window();
                                });
                            }
                            cx.quit();
                            return true;
                        }
                    }
                }
                false
            });

            if stop {
                break;
            }
        })
        .detach();
    });

    0
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn has_display() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
}

fn wait_for_prompt(api: &PromptApi) -> Option<PendingPrompt> {
    let mut unreachable_polls = 0;
    loop {
        match api.pending() {
            Ok(Some(prompt)) => return Some(prompt),
            Ok(None) => unreachable_polls = 0,
            Err(reason) => {
                unreachable_polls += 1;
                if unreachable_polls >= UNREACHABLE_POLL_LIMIT {
                    eprintln!(
                        "[GUI] Daemon unreachable ({}); closing the prompt client.",
                        reason
                    );
                    return None;
                }
            }
        }
        std::thread::sleep(IDLE_POLL);
    }
}

struct ActiveWindow {
    window: AnyWindowHandle,
    view: Entity<GpuiPromptView>,
}

struct CoordinatorState {
    active: Option<ActiveWindow>,
    unreachable_polls: u32,
    theme_mode: Rc<RefCell<ThemeMode>>,
    once: bool,
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    tray: Option<TrayState>,
}

fn window_options(cx: &App) -> WindowOptions {
    let bounds = Bounds::centered(None, size(px(WINDOW_WIDTH), px(WINDOW_HEIGHT)), cx);
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some("WebAuthn Verification — VrtFido".into()),
            ..Default::default()
        }),
        focus: true,
        show: true,
        is_movable: true,
        is_resizable: true,
        app_id: Some("dev.vrtfido.prompt.gpui".into()),
        ..Default::default()
    }
}

fn open_prompt_window(
    api: &PromptApi,
    prompt: PendingPrompt,
    state: &Rc<RefCell<CoordinatorState>>,
    cx: &mut App,
) {
    println!(
        "[GUI] Verification request #{}: opening the prompt window.",
        prompt.request_id
    );
    let api_clone = api.clone();
    let state_clone = state.clone();
    let theme_mode = state.borrow().theme_mode.clone();

    let task = gpui_kit::open_window(window_options(cx), cx, move |window, cx| {
        Theme::change(*theme_mode.borrow(), Some(window), cx);

        let view = cx.new(|cx| {
            GpuiPromptView::new(api_clone.clone(), prompt, theme_mode.clone(), window, cx)
        });

        let view_close = view.clone();
        let api_close = api_clone.clone();
        let state_close = state_clone.clone();
        let once_close = state_clone.borrow().once;
        window.on_window_should_close(cx, move |_, cx| {
            state_close.borrow_mut().active = None;
            let (settled, request_id, enroll_running) = {
                let v = view_close.read(cx);
                let enrolling = v
                    .enroll
                    .as_ref()
                    .map(|e| e.running || e.starting)
                    .unwrap_or(false);
                (v.settled, v.prompt.request_id, enrolling)
            };
            if !settled {
                let api_bg = api_close.clone();
                if once_close {
                    cx.spawn(async move |cx| {
                        cx.background_executor()
                            .spawn(async move {
                                if enroll_running {
                                    let _ = api_bg.cancel_enrollment();
                                }
                                let _ = api_bg.reject_pending(request_id, CLOSE_REASON);
                            })
                            .await;
                        cx.update(|cx| cx.quit());
                    })
                    .detach();
                } else {
                    std::thread::spawn(move || {
                        if enroll_running {
                            let _ = api_bg.cancel_enrollment();
                        }
                        let _ = api_bg.reject_pending(request_id, CLOSE_REASON);
                    });
                }
            } else if once_close {
                cx.quit();
            }
            true
        });

        println!(
            "[GUI] VrtFido prompt window ready on {}.",
            api_clone.dashboard_url()
        );
        view
    });

    let state_done = state.clone();
    cx.spawn(async move |cx| {
        if let Ok((window, view)) = task.await {
            cx.update(|cx| {
                state_done.borrow_mut().active = Some(ActiveWindow { window, view });
                cx.activate(true);
            });
        }
    })
    .detach();
}

struct EnrollmentViewState {
    name_input: Entity<InputState>,
    starting: bool,
    running: bool,
    finished: bool,
    progress: Option<EnrollProgress>,
    last_progress_at: Instant,
    finished_at: Option<Instant>,
    notice: Option<(String, bool)>,
    _subscription: Subscription,
}

struct GpuiPromptView {
    api: PromptApi,
    prompt: PendingPrompt,
    pin_input: Entity<InputState>,
    remember_requested: bool,
    selected_credential_id: Option<String>,
    busy: bool,
    scanning_fp: bool,
    settled: bool,
    error_msg: Option<String>,
    enroll: Option<EnrollmentViewState>,
    theme_mode: Rc<RefCell<ThemeMode>>,
    focus_handle: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

impl GpuiPromptView {
    fn new(
        api: PromptApi,
        prompt: PendingPrompt,
        theme_mode: Rc<RefCell<ThemeMode>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let placeholder = if prompt.is_security_setup {
            "Enter 6-digit PIN"
        } else {
            "Create 6-digit Activation PIN"
        };
        let pin_input = cx.new(|cx| {
            InputState::new(window, cx)
                .masked(true)
                .placeholder(placeholder)
        });

        let sub = cx.subscribe_in(
            &pin_input,
            window,
            |this, _, ev: &InputEvent, window, cx| {
                if matches!(ev, InputEvent::PressEnter { .. }) {
                    this.approve_primary(window, cx);
                }
            },
        );

        let focus_handle = cx.focus_handle();
        if prompt.session_remembered {
            focus_handle.focus(window, cx);
        } else if !prompt.is_security_setup || prompt.pin_configured {
            pin_input.update(cx, |input, cx| input.focus(window, cx));
        } else {
            focus_handle.focus(window, cx);
        }

        let remember_requested = prompt.remember_requested;
        let selected_credential_id = prompt
            .selected_credential_id
            .clone()
            .or_else(|| prompt.accounts.first().map(|a| a.id.clone()));

        Self {
            api,
            prompt,
            pin_input,
            remember_requested,
            selected_credential_id,
            busy: false,
            scanning_fp: false,
            settled: false,
            error_msg: None,
            enroll: None,
            theme_mode,
            focus_handle,
            _subscriptions: vec![sub],
        }
    }

    fn sync_prompt(&mut self, next: PendingPrompt, window: &mut Window, cx: &mut Context<Self>) {
        if next.request_id != self.prompt.request_id {
            self.busy = false;
            self.scanning_fp = false;
            self.settled = false;
            self.error_msg = None;
            self.enroll = None;
            self.remember_requested = next.remember_requested;
            self.selected_credential_id = next
                .selected_credential_id
                .clone()
                .or_else(|| next.accounts.first().map(|a| a.id.clone()));
            let placeholder = if next.is_security_setup {
                "Enter 6-digit PIN"
            } else {
                "Create 6-digit Activation PIN"
            };
            self.pin_input = cx.new(|cx| {
                InputState::new(window, cx)
                    .masked(true)
                    .placeholder(placeholder)
            });
            let sub = cx.subscribe_in(
                &self.pin_input,
                window,
                |this, _, ev: &InputEvent, window, cx| {
                    if matches!(ev, InputEvent::PressEnter { .. }) {
                        this.approve_primary(window, cx);
                    }
                },
            );
            self._subscriptions = vec![sub];
            if !next.session_remembered && (!next.is_security_setup || next.pin_configured) {
                self.pin_input
                    .update(cx, |input, cx| input.focus(window, cx));
            }
        } else if !self.busy {
            self.remember_requested = next.remember_requested;
            if let Some(sel) = &next.selected_credential_id {
                self.selected_credential_id = Some(sel.clone());
            }
        }

        // Check enrollment watchdog / auto-close timer on every tick.
        if let Some(enroll) = self.enroll.as_mut() {
            if let Some(done_at) = enroll.finished_at {
                if done_at.elapsed() >= ENROLL_NOTICE_HOLD {
                    self.enroll = None;
                }
            } else if enroll.running && enroll.last_progress_at.elapsed() >= ENROLL_ABANDON {
                enroll.running = false;
                enroll.finished = true;
                enroll.finished_at = Some(Instant::now());
                enroll.notice = Some((
                    "Enrollment timed out waiting for sensor input.".to_string(),
                    true,
                ));
                let api = self.api.clone();
                cx.background_executor()
                    .spawn(async move {
                        let _ = api.cancel_enrollment();
                    })
                    .detach();
            }
        }

        self.prompt = next;
        cx.notify();
    }

    fn should_poll_enrollment(&self) -> bool {
        self.enroll
            .as_ref()
            .map(|e| e.running && !e.finished)
            .unwrap_or(false)
    }

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next = next_theme_mode(cx.theme().is_dark());
        Theme::change(next, Some(window), cx);
        *self.theme_mode.borrow_mut() = next;
        save_theme_mode(next);
        cx.notify();
    }

    fn select_account(&mut self, credential_id: String, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.selected_credential_id = Some(credential_id.clone());
        self.error_msg = None;
        cx.notify();

        let api = self.api.clone();
        let req_id = self.prompt.request_id;
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api.select_account(req_id, &credential_id) })
                .await;
            if let Err(err) = res {
                let _ = this.update(cx, |view, cx| {
                    view.error_msg = Some(err);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn toggle_remember(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.remember_requested = enabled;
        self.error_msg = None;
        cx.notify();

        let api = self.api.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api.set_remember_requested(enabled) })
                .await;
            if let Err(err) = res {
                let _ = this.update(cx, |view, cx| {
                    view.error_msg = Some(err);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn approve_primary(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.scanning_fp {
            return;
        }

        let (method, pin): (&'static str, Option<String>) = if self.prompt.session_remembered {
            ("REMEMBERED", None)
        } else if !self.prompt.is_security_setup {
            let raw = self.pin_input.read(cx).value().to_string();
            let Some(valid) = checked_pin(&raw) else {
                self.error_msg = Some("Activation PIN must be exactly 6 digits.".to_string());
                cx.notify();
                return;
            };
            ("SETUP", Some(valid))
        } else if self.prompt.pin_configured {
            let raw = self.pin_input.read(cx).value().to_string();
            let Some(valid) = checked_pin(&raw) else {
                self.error_msg = Some("PIN must be exactly 6 digits.".to_string());
                cx.notify();
                return;
            };
            ("PIN", Some(valid))
        } else if self.prompt.hardware_sensor_available && self.prompt.fp_count > 0 {
            self.approve_fingerprint(cx);
            return;
        } else {
            self.error_msg = Some("No verification method configured.".to_string());
            cx.notify();
            return;
        };

        self.run_approve(method, pin, cx);
    }

    fn approve_fingerprint(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.scanning_fp {
            return;
        }
        self.scanning_fp = true;
        self.error_msg = None;
        cx.notify();
        self.run_approve("FINGERPRINT", None, cx);
    }

    fn run_approve(&mut self, method: &'static str, pin: Option<String>, cx: &mut Context<Self>) {
        self.busy = true;
        self.error_msg = None;
        cx.notify();

        let api = self.api.clone();
        let req_id = self.prompt.request_id;
        let cred_id = self.selected_credential_id.clone();
        let remember = self.remember_requested;

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    api.approve_pending(req_id, method, pin.as_deref(), cred_id, Some(remember))
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                view.scanning_fp = false;
                match res {
                    Ok(()) => {
                        view.settled = true;
                    }
                    Err(err) => {
                        view.error_msg = Some(err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn reject(&mut self, reason: &'static str, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error_msg = None;
        cx.notify();

        let api = self.api.clone();
        let req_id = self.prompt.request_id;
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api.reject_pending(req_id, reason) })
                .await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                match res {
                    Ok(()) => {
                        view.settled = true;
                    }
                    Err(err) => {
                        view.error_msg = Some(err);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn open_enrollment(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.scanning_fp {
            return;
        }
        let name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Label (e.g. Right Index, Left Thumb...)")
        });
        let sub = cx.subscribe_in(&name_input, window, |this, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::PressEnter { .. }) {
                this.start_enrollment(cx);
            }
        });
        name_input.update(cx, |input, cx| input.focus(window, cx));
        self.enroll = Some(EnrollmentViewState {
            name_input,
            starting: false,
            running: false,
            finished: false,
            progress: None,
            last_progress_at: Instant::now(),
            finished_at: None,
            notice: None,
            _subscription: sub,
        });
        self.error_msg = None;
        cx.notify();
    }

    fn start_enrollment(&mut self, cx: &mut Context<Self>) {
        let Some(enroll) = self.enroll.as_mut() else {
            return;
        };
        if enroll.starting || enroll.running {
            return;
        }
        let name = enroll.name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            enroll.notice = Some((
                "Please enter a label for the fingerprint.".to_string(),
                true,
            ));
            cx.notify();
            return;
        }
        enroll.starting = true;
        enroll.notice = None;
        cx.notify();

        let api = self.api.clone();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { api.start_enrollment(&name) })
                .await;
            let _ = this.update(cx, |view, cx| {
                if let Some(enroll) = view.enroll.as_mut() {
                    enroll.starting = false;
                    match res {
                        Ok(()) => {
                            enroll.running = true;
                            enroll.finished = false;
                            enroll.last_progress_at = Instant::now();
                        }
                        Err(err) => {
                            enroll.notice = Some((err, true));
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn apply_enrollment_status(
        &mut self,
        result: Result<EnrollProgress, String>,
        cx: &mut Context<Self>,
    ) {
        let Some(enroll) = self.enroll.as_mut() else {
            return;
        };
        match result {
            Ok(progress) => {
                let changed = enroll
                    .progress
                    .as_ref()
                    .map(|prev| {
                        prev.stage != progress.stage
                            || prev.status != progress.status
                            || prev.message != progress.message
                    })
                    .unwrap_or(true);
                if changed {
                    enroll.last_progress_at = Instant::now();
                }
                if !progress.active {
                    enroll.running = false;
                    enroll.finished = true;
                    enroll.finished_at = Some(Instant::now());
                    if progress.status == "completed" {
                        enroll.notice = Some((
                            if progress.message.is_empty() {
                                "Fingerprint enrolled successfully.".to_string()
                            } else {
                                progress.message.clone()
                            },
                            false,
                        ));
                    } else if let Some(err) = &progress.error {
                        enroll.notice = Some((err.clone(), true));
                    }
                }
                enroll.progress = Some(progress);
            }
            Err(err) => {
                enroll.running = false;
                enroll.finished = true;
                enroll.finished_at = Some(Instant::now());
                enroll.notice = Some((err, true));
            }
        }
        cx.notify();
    }

    fn cancel_enrollment(&mut self, cx: &mut Context<Self>) {
        let running = self
            .enroll
            .as_ref()
            .map(|e| e.running || e.starting)
            .unwrap_or(false);
        self.enroll = None;
        cx.notify();
        if running {
            let api = self.api.clone();
            cx.background_executor()
                .spawn(async move {
                    let _ = api.cancel_enrollment();
                })
                .detach();
        }
    }
}

impl Render for GpuiPromptView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let is_dark = theme.is_dark();
        let remaining = seconds_left(&self.prompt);
        let has_fp = self.prompt.hardware_sensor_available && self.prompt.fp_count > 0;
        let is_enrolling = self.enroll.is_some();

        let header_icon = if is_enrolling {
            AllIconName::LockKeyhole
        } else if self.prompt.operation == "MakeCredential" {
            AllIconName::KeyRound
        } else {
            AllIconName::ShieldCheck
        };

        let header_title = if is_enrolling {
            "Fingerprint Enrollment"
        } else {
            "WebAuthn Verification"
        };
        let header_subtitle = if is_enrolling {
            "6-stage USB biometric registration"
        } else {
            operation_label(&self.prompt.operation)
        };

        let timer_tag = if remaining <= 15 {
            Tag::warning()
        } else {
            Tag::secondary()
        }
        .small()
        .rounded_full()
        .child(format!("{}s", remaining));

        let theme_btn = Button::new("theme-toggle")
            .ghost()
            .small()
            .icon(Icon::new(if is_dark {
                IconName::Sun
            } else {
                IconName::Moon
            }))
            .tooltip(if is_dark {
                "Switch to Light mode"
            } else {
                "Switch to Dark mode"
            })
            .on_click(cx.listener(|this, _, window, cx| {
                this.toggle_theme(window, cx);
            }));

        let mut body = v_flex().px_5().py_2().gap_3();

        if let Some(enroll) = self.enroll.as_ref() {
            let idle = !enroll.running && !enroll.starting && !enroll.finished;
            if idle {
                body = body
                    .child(
                        Alert::info(
                            "enroll-hint",
                            "Enter a label for this finger, then touch and lift your finger 6 times when prompted.",
                        )
                        .small(),
                    )
                    .child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child("Fingerprint Label"),
                            )
                            .child(Input::new(&enroll.name_input)),
                    );
            } else {
                let (stage, total, message, status) = match enroll.progress.as_ref() {
                    Some(p) => (
                        p.stage,
                        p.total_stages,
                        p.message.clone(),
                        p.status.as_str(),
                    ),
                    None => (
                        0,
                        6,
                        "Connecting to USB fingerprint sensor...".to_string(),
                        "info",
                    ),
                };
                let pct = enrollment_progress_percent(stage, total);
                let stage_badge = match status {
                    "completed" => Tag::success(),
                    "error" => Tag::danger(),
                    _ => Tag::secondary(),
                }
                .small()
                .rounded_full()
                .child(format!("Stage {} / {}", stage, total));

                body = body
                    .child(
                        v_flex()
                            .p_3()
                            .gap_2p5()
                            .rounded_lg()
                            .bg(theme.secondary)
                            .border_1()
                            .border_color(theme.border)
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(theme.foreground)
                                            .child(if status == "finger_lift" {
                                                "Lift your finger"
                                            } else {
                                                "Scan in progress"
                                            }),
                                    )
                                    .child(stage_badge),
                            )
                            .child(Progress::new("enroll-progress").value(pct)),
                    )
                    .child(match status {
                        "completed" => Alert::success("enroll-msg", message).small(),
                        "error" => Alert::error("enroll-msg", message).small(),
                        _ => Alert::info("enroll-msg", message).small(),
                    });

                if !enroll.finished {
                    body = body.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("Lift your finger between each of the 6 captures."),
                    );
                }
            }

            if let Some((notice_text, is_err)) = &enroll.notice {
                if *is_err {
                    body = body.child(Alert::error("enroll-notice", notice_text.clone()).small());
                } else {
                    body = body.child(Alert::success("enroll-notice", notice_text.clone()).small());
                }
            }
        } else {
            // Request summary card
            body = body.child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .rounded_lg()
                    .bg(theme.secondary)
                    .border_1()
                    .border_color(theme.border)
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        Icon::new(IconName::Globe)
                                            .small()
                                            .text_color(theme.muted_foreground),
                                    )
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_semibold()
                                            .text_color(theme.foreground)
                                            .child(self.prompt.rp_id.clone()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!("#{}", self.prompt.request_id)),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(IconName::CircleUser)
                                    .small()
                                    .text_color(theme.muted_foreground),
                            )
                            .child(div().text_xs().text_color(theme.muted_foreground).child(
                                if self.prompt.user_name.is_empty() {
                                    "Discoverable credential".to_string()
                                } else {
                                    self.prompt.user_name.clone()
                                },
                            )),
                    ),
            );

            // Security warning
            body = body.child(Alert::warning("sec-warn", SECURITY_WARNING).small());

            // Multi-account picker
            if self.prompt.accounts.len() > 1 {
                let mut accounts_col = v_flex().gap_1p5().child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(theme.muted_foreground)
                        .child("Choose Account"),
                );

                for (idx, account) in self.prompt.accounts.iter().enumerate() {
                    let is_selected = self.selected_credential_id.as_deref() == Some(&account.id);
                    let cred_id = account.id.clone();
                    let display = account_label(account);
                    let subtitle = account.user_name.clone();

                    accounts_col = accounts_col.child(
                        h_flex()
                            .id(("account-option", idx))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .border_1()
                            .cursor_pointer()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .when(is_selected, |el| {
                                el.bg(theme.accent).border_color(theme.primary)
                            })
                            .when(!is_selected, |el| {
                                el.bg(theme.background)
                                    .border_color(theme.border)
                                    .hover(|s| s.bg(theme.secondary))
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.select_account(cred_id.clone(), cx);
                            }))
                            .child(
                                v_flex()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_sm()
                                            .font_medium()
                                            .text_color(theme.foreground)
                                            .child(display),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(subtitle),
                                    ),
                            )
                            .when(is_selected, |el| {
                                el.child(
                                    Icon::new(IconName::CircleCheck)
                                        .small()
                                        .text_color(theme.primary),
                                )
                            }),
                    );
                }

                body = body.child(accounts_col);
            }

            // Verification / Setup section
            if self.prompt.session_remembered {
                body = body.child(
                    Alert::success(
                        "session-ok",
                        "This session is already verified. Confirm your selection and approve.",
                    )
                    .small(),
                );
            } else if !self.prompt.is_security_setup {
                body = body
                    .child(
                        Alert::warning(
                            "setup-warn",
                            "Security is not configured yet. Create a 6-digit Activation PIN to protect future requests.",
                        )
                        .small(),
                    )
                    .child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child("Activation PIN (6 digits)"),
                            )
                            .child(Input::new(&self.pin_input).mask_toggle()),
                    )
                    .child(
                        Checkbox::new("remember-session")
                            .label("Remember verification for this session")
                            .checked(self.remember_requested)
                            .disabled(self.busy)
                            .on_change(cx.listener(|this, checked, _, cx| {
                                this.toggle_remember(*checked, cx);
                            })),
                    );
            } else {
                if self.prompt.pin_configured {
                    body = body.child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child("Security PIN"),
                            )
                            .child(Input::new(&self.pin_input).mask_toggle()),
                    );
                }

                body = body.child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            Checkbox::new("remember-session")
                                .label("Remember for this session")
                                .checked(self.remember_requested)
                                .disabled(self.busy)
                                .on_change(cx.listener(|this, checked, _, cx| {
                                    this.toggle_remember(*checked, cx);
                                })),
                        )
                        .child(
                            Button::new("add-fp-btn")
                                .ghost()
                                .small()
                                .icon(Icon::new(IconName::Plus))
                                .label("Add Fingerprint")
                                .disabled(
                                    !self.prompt.hardware_sensor_available
                                        || self.busy
                                        || self.scanning_fp,
                                )
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_enrollment(window, cx);
                                })),
                        ),
                );

                if !self.prompt.hardware_sensor_available {
                    body = body.child(div().text_xs().text_color(theme.muted_foreground).child(
                        "USB fingerprint sensor not detected — connect sensor to enroll or scan.",
                    ));
                }
            }

            if self.scanning_fp {
                body = body.child(
                    Alert::info(
                        "fp-scanning",
                        "Waiting for fingerprint — touch the USB sensor now.",
                    )
                    .small(),
                );
            }

            if let Some(err) = &self.error_msg {
                body = body.child(Alert::error("err-alert", err.clone()).small());
            }
        }

        // Footer buttons
        let footer = if let Some(enroll) = self.enroll.as_ref() {
            let idle = !enroll.running && !enroll.starting && !enroll.finished;
            h_flex()
                .px_5()
                .py_3()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    Button::new("enroll-cancel-btn")
                        .danger()
                        .outline()
                        .label("Cancel")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_enrollment(cx);
                        })),
                )
                .when(idle, |el| {
                    el.child(
                        Button::new("enroll-start-btn")
                            .primary()
                            .label("Start Scan")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.start_enrollment(cx);
                            })),
                    )
                })
        } else {
            let approve_label = if self.prompt.session_remembered {
                "Approve"
            } else if !self.prompt.is_security_setup {
                "Activate & Approve"
            } else if self.prompt.pin_configured {
                "Approve with PIN"
            } else {
                "Approve"
            };

            let mut footer_right = h_flex().gap_2().items_center();
            if has_fp && !self.prompt.session_remembered && self.prompt.is_security_setup {
                footer_right = footer_right.child(
                    Button::new("fp-btn")
                        .secondary()
                        .icon(Icon::new(AllIconName::LockKeyhole))
                        .label("Fingerprint")
                        .loading(self.scanning_fp)
                        .disabled(self.busy || self.scanning_fp)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.approve_fingerprint(cx);
                        })),
                );
            }

            if self.prompt.pin_configured
                || self.prompt.session_remembered
                || !self.prompt.is_security_setup
            {
                footer_right = footer_right.child(
                    Button::new("approve-btn")
                        .primary()
                        .label(approve_label)
                        .loading(self.busy && !self.scanning_fp)
                        .disabled(self.busy || self.scanning_fp)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.approve_primary(window, cx);
                        })),
                );
            }

            h_flex()
                .px_5()
                .py_3()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    Button::new("reject-btn")
                        .danger()
                        .outline()
                        .label("Reject")
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.reject(REJECT_REASON, cx);
                        })),
                )
                .child(footer_right)
        };

        v_flex()
            .id("vrtfido-gpui-root")
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" {
                    if this.enroll.is_some() {
                        this.cancel_enrollment(cx);
                    } else {
                        this.reject(ESCAPE_REASON, cx);
                    }
                }
            }))
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            // Header
            .child(
                h_flex()
                    .px_5()
                    .pt_4()
                    .pb_3()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_3()
                            .child(
                                h_flex()
                                    .size_9()
                                    .items_center()
                                    .justify_center()
                                    .rounded_lg()
                                    .bg(theme.secondary)
                                    .border_1()
                                    .border_color(theme.border)
                                    .child(Icon::new(header_icon).text_color(theme.primary)),
                            )
                            .child(
                                v_flex()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_semibold()
                                            .text_color(theme.foreground)
                                            .child(header_title),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child(header_subtitle),
                                    ),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1p5()
                            .child(timer_tag)
                            .child(theme_btn),
                    ),
            )
            // Scrollable body
            .child(div().flex_1().overflow_y_scrollbar().child(body))
            // Pinned footer
            .child(Separator::horizontal())
            .child(footer)
    }
}

fn checked_pin(pin: &str) -> Option<String> {
    let trimmed = pin.trim();
    if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn operation_label(operation: &str) -> &'static str {
    match operation {
        "MakeCredential" => "Create New Passkey",
        "GetAssertion" => "Sign in with Passkey",
        _ => "Security Key Request",
    }
}

fn account_label(account: &PendingAccountOption) -> String {
    if account.user_display_name.is_empty() {
        account.user_name.clone()
    } else {
        account.user_display_name.clone()
    }
}

fn seconds_left(prompt: &PendingPrompt) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let elapsed = now.saturating_sub(prompt.created_at_secs);
    prompt.timeout_seconds.saturating_sub(elapsed)
}

fn next_theme_mode(is_dark: bool) -> ThemeMode {
    if is_dark {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    }
}

fn theme_config_path() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .or_else(|| std::env::var_os("LOCALAPPDATA"))
            .filter(|v| !v.is_empty())
            .map(|dir| {
                std::path::PathBuf::from(dir)
                    .join("vrtfido")
                    .join("gui-theme")
            })
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                std::path::PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("vrtfido")
                    .join("gui-theme")
            })
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| std::path::PathBuf::from(home).join(".config"))
            })?;
        Some(base.join("vrtfido").join("gui-theme"))
    }
}

fn parse_theme_mode(raw: &str) -> Option<ThemeMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "light" => Some(ThemeMode::Light),
        "dark" => Some(ThemeMode::Dark),
        _ => None,
    }
}

fn theme_mode_as_str(mode: ThemeMode) -> &'static str {
    if mode.is_dark() {
        "dark"
    } else {
        "light"
    }
}

fn load_theme_mode_from(path: &std::path::Path) -> ThemeMode {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| parse_theme_mode(&raw))
        .unwrap_or(ThemeMode::Dark)
}

fn save_theme_mode_to(path: &std::path::Path, mode: ThemeMode) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format!("{}\n", theme_mode_as_str(mode)))
}

fn load_saved_theme_mode() -> ThemeMode {
    theme_config_path()
        .map(|path| load_theme_mode_from(&path))
        .unwrap_or(ThemeMode::Dark)
}

fn save_theme_mode(mode: ThemeMode) {
    if let Some(path) = theme_config_path() {
        if let Err(err) = save_theme_mode_to(&path, mode) {
            eprintln!(
                "[GUI] Could not save theme preference to {}: {}",
                path.display(),
                err
            );
        }
    }
}

fn enrollment_progress_percent(stage: u32, total_stages: u32) -> f32 {
    if total_stages == 0 {
        0.0
    } else {
        ((stage as f32 / total_stages as f32) * 100.0).clamp(0.0, 100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_account(user_name: &str, display_name: &str) -> PendingAccountOption {
        PendingAccountOption {
            id: "cred-1".into(),
            user_name: user_name.into(),
            user_display_name: display_name.into(),
            last_used_at: String::new(),
            created_at: String::new(),
        }
    }

    #[test]
    fn checked_pin_accepts_only_six_digits() {
        assert_eq!(checked_pin("123456"), Some("123456".into()));
        assert_eq!(checked_pin(" 000042 "), Some("000042".into()));
        assert_eq!(checked_pin("12345"), None);
        assert_eq!(checked_pin("1234567"), None);
        assert_eq!(checked_pin("12a456"), None);
    }

    #[test]
    fn operation_labels_match_expected_copy() {
        assert_eq!(operation_label("MakeCredential"), "Create New Passkey");
        assert_eq!(operation_label("GetAssertion"), "Sign in with Passkey");
        assert_eq!(operation_label("Other"), "Security Key Request");
    }

    #[test]
    fn account_labels_prefer_display_name() {
        assert_eq!(account_label(&sample_account("a@b.c", "Alice")), "Alice");
        assert_eq!(account_label(&sample_account("a@b.c", "")), "a@b.c");
    }

    #[test]
    fn theme_mode_toggles_cleanly() {
        assert_eq!(next_theme_mode(false), ThemeMode::Dark);
        assert_eq!(next_theme_mode(true), ThemeMode::Light);
    }

    #[test]
    fn missing_or_invalid_theme_file_defaults_to_dark() {
        let dir =
            std::env::temp_dir().join(format!("vrtfido_theme_default_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let missing = dir.join("missing-theme");
        assert_eq!(load_theme_mode_from(&missing), ThemeMode::Dark);

        let invalid = dir.join("invalid-theme");
        std::fs::write(&invalid, "sepia\n").expect("write invalid");
        assert_eq!(load_theme_mode_from(&invalid), ThemeMode::Dark);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn theme_mode_persists_light_and_dark_across_reloads() {
        let dir =
            std::env::temp_dir().join(format!("vrtfido_theme_persist_{}", std::process::id()));
        let path = dir.join("vrtfido").join("gui-theme");

        save_theme_mode_to(&path, ThemeMode::Light).expect("save light");
        assert_eq!(load_theme_mode_from(&path), ThemeMode::Light);

        save_theme_mode_to(&path, ThemeMode::Dark).expect("save dark");
        assert_eq!(load_theme_mode_from(&path), ThemeMode::Dark);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enrollment_progress_clamps_percent() {
        assert_eq!(enrollment_progress_percent(0, 6), 0.0);
        assert_eq!(enrollment_progress_percent(3, 6), 50.0);
        assert_eq!(enrollment_progress_percent(6, 6), 100.0);
        assert_eq!(enrollment_progress_percent(0, 0), 0.0);
    }
}
