//! Entry point for `vrtfido-gui-gpui`, the GPUI-rendered VrtFido prompt window.

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: vrtfido-gui-gpui [--host <HOST>] [--port <PORT>] [--api-token <TOKEN>] [--no-tray] [--once]");
        println!();
        println!("Renders the VrtFido verification window with GPUI and drives it through");
        println!("the daemon's local API (default 127.0.0.1:10209).");
        println!();
        println!("  --no-tray   Do not add the menu-bar / notification-area icon (macOS and");
        println!("              Windows; the daemon passes this on when it runs with --no-tray).");
        println!("  --once      Show the currently pending verification prompt and exit as");
        println!("              soon as it settles (used when spawned on demand by the daemon).");
        return;
    }

    let host = value_of(&args, "--host").unwrap_or_else(|| "127.0.0.1".to_string());
    let port = value_of(&args, "--port")
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(10209);
    if let Some(token) = value_of(&args, "--api-token") {
        std::env::set_var("VRTFIDO_API_TOKEN", token);
    }
    let tray = !args.iter().any(|a| a == "--no-tray");
    let once = args.iter().any(|a| a == "--once");

    std::process::exit(vrtfido_core::gui_gpui::run(&host, port, tray, once));
}

fn value_of(args: &[String], flag: &str) -> Option<String> {
    let with_equals = format!("{}=", flag);
    for (index, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(index + 1).cloned();
        }
        if let Some(value) = arg.strip_prefix(&with_equals) {
            return Some(value.to_string());
        }
    }
    None
}
