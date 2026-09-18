use std::io;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

/// Per-user startup lives in the registry: the `Run` key is read at every logon and needs no
/// administrator rights, unlike a Task Scheduler entry or a service.
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "VrtFido";

fn run_key(access: u32) -> io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, access)
}

pub(crate) fn is_enabled() -> bool {
    run_key(KEY_READ)
        .and_then(|key| key.get_value::<String, _>(VALUE_NAME))
        .is_ok()
}

pub(crate) fn set_enabled_with_args(
    enabled: bool,
    custom_args: Option<&[String]>,
) -> io::Result<()> {
    let key = run_key(KEY_READ | KEY_WRITE)?;

    if enabled {
        let exe = super::startup_exe()?;
        // The value is one command line, so every word is quoted on its own before it is
        // joined: a path like `C:\Program Files\...` would otherwise split into two arguments.
        let mut command = vec![super::quote_arg(&exe.display().to_string())];
        let retained = match custom_args {
            Some(args) => args.to_vec(),
            None => super::get_retained_startup_args(),
        };
        super::reject_insecure_startup_args(&retained)?;
        command.extend(retained.iter().map(|argument| super::quote_arg(argument)));
        if !command.iter().any(|a| a == "--daemon") {
            command.push("--daemon".to_string());
        }
        key.set_value(VALUE_NAME, &command.join(" "))
    } else {
        match key.delete_value(VALUE_NAME) {
            // Nothing to remove is exactly the state the caller asked for.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// Rewrite the value when its executable has changed or it still carries a legacy database credentials.
/// Nothing to do - and nothing created - when autostart is off.
pub(crate) fn refresh() -> io::Result<()> {
    let key = match run_key(KEY_READ | KEY_WRITE) {
        Ok(key) => key,
        Err(_) => return Ok(()),
    };
    let command = match key.get_value::<String, _>(VALUE_NAME) {
        Ok(command) => command,
        Err(_) => return Ok(()),
    };

    let mut retained = super::get_retained_startup_args();
    let exe = super::startup_exe()?;
    let (recorded, args) = super::split_exec(&command);
    let parsed_args = super::split_command_args(&args);
    if !retained.is_empty() {
        super::preserve_legacy_database_selection(&mut retained, &parsed_args)?;
        return set_enabled_with_args(true, Some(&retained));
    }

    let migrated_args = super::migrate_stored_database_args(&parsed_args)?;
    if recorded == exe.display().to_string() && migrated_args.is_none() {
        return Ok(());
    }

    // Same shape as `set_enabled_with_args`: one quoted word per argument. If an older entry still contains
    // a database credentials, move it to the credential store before writing the sanitized command.
    let suffix = match migrated_args {
        Some(safe_args) => {
            let rendered = super::render_command_args(&safe_args);
            if rendered.is_empty() {
                String::new()
            } else {
                format!(" {rendered}")
            }
        }
        None => args,
    };
    key.set_value(
        VALUE_NAME,
        &format!("{}{}", super::quote_arg(&exe.display().to_string()), suffix),
    )
}
