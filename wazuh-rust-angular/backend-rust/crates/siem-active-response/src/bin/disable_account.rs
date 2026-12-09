//! SOAR identity response (not in upstream): disables a user account, or enables it again.
//! Run on a domain controller's agent it changes the domain account (on a DC `net user` works on
//! the domain); on any other PC the local account. extra_args: `user=<name>` (a UPN or
//! `DOMAIN\name` is reduced to the name, `edr::account_name`), `enable` to enable it again.
//! Built-in and computer accounts are refused.

#[cfg(windows)]
use siem_active_response::{edr::*, *};

fn main() {
    #[cfg(windows)]
    std::process::exit(win_main());
    #[cfg(not(windows))]
    std::process::exit(-1);
}

#[cfg(windows)]
fn win_main() -> i32 {
    // This must be always the first instruction
    dll_guard::enable();
    let argv0 = argv0();
    let Some((action, input)) = setup_and_check_message(&argv0) else { return -1 };
    if action != Action::Add {
        write_debug_file(&argv0, b"Ended");
        return 0;
    }
    let enable = has_extra_flag(&input, "enable");
    let r = account_name(&extra_arg(&input, "user").unwrap_or_default()).and_then(|user| {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        // arguments, not a shell line: the name is one argument
        let out = std::process::Command::new(format!(r"{root}\System32\net.exe"))
            .args(["user", &user, if enable { "/active:yes" } else { "/active:no" }])
            .output()
            .map_err(|e| format!("net.exe: {e}"))?;
        if out.status.success() {
            Ok(user)
        } else {
            Err(format!("net user {user}: {}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    });
    let m = match &r {
        Ok(u) => format!("{{\"message\":{},\"user\":{},\"state\":\"{}\",\"status\":\"success\",\"script\":\"disable-account\"}}", json_str(&format!("Account {u} {}", if enable { "enabled" } else { "disabled" })), json_str(u), if enable { "enabled" } else { "disabled" }),
        Err(e) => format!("{{\"message\":{},\"status\":\"failed\",\"script\":\"disable-account\"}}", json_str(e)),
    };
    write_debug_file(&argv0, m.as_bytes());
    write_debug_file(&argv0, b"Ended");
    if r.is_ok() { 0 } else { -1 }
}
