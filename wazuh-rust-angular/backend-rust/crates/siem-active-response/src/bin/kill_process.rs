//! EDR response (not in upstream): ends a process on the endpoint and what it started, also when
//! the process itself has already closed (a dropper that starts the next program and leaves).
//! extra_args: `pid=<n>`, optionally `start=<Unix seconds>` and `image=<full path or file name>`
//! (the process is left alone when the PID is now another one: PIDs are reused), and
//! `child=<pid>|<start>|<image>` for each process the manager knows it started. Critical Windows
//! processes and the agent are never killed (`edr::kill_refusal`).
//! `id=<text>` comes back in the result line, which goes to the log; the agent sends it
//! to the manager, which shows it.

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
    let id = extra_arg(&input, "id").unwrap_or_default();
    let r = kill_request(&input).map(|(root, children)| kill(&root, &children)).unwrap_or_else(|e| Outcome { refused: vec![e], ..Default::default() });
    let (status, message) = r.summary();
    let list = |v: &[Proc]| v.iter().map(|p| format!("{{\"pid\":{},\"image\":{}}}", p.pid, json_str(&p.image))).collect::<Vec<_>>().join(",");
    let m = format!("{{\"message\":{},\"id\":{},\"killed\":[{}],\"status\":\"{status}\",\"script\":\"kill-process\"}}", json_str(&message), json_str(&id), list(&r.killed));
    write_debug_file(&argv0, m.as_bytes());
    println!("{m}");
    write_debug_file(&argv0, b"Ended");
    if status == "failed" { -1 } else { 0 }
}

/// Passes over the running processes: one ends what is there, the next what started meanwhile.
#[cfg(windows)]
const PASSES: usize = 3;

#[cfg(windows)]
fn kill(root: &Wanted, children: &[Wanted]) -> Outcome {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut out = Outcome { root: Some(root.clone()), ..Default::default() };
    let mut procs = running();
    let first = procs.iter().find(|p| root.is(p)).cloned();
    // the id is in use, but not by a process known to be the one asked for
    if first.is_none() && root.start.is_none() {
        if let Some(p) = procs.iter().find(|p| p.pid == root.pid) {
            out.refused.push(format!("process {} now runs {}, not {}", root.pid, p.image, root.image.as_deref().unwrap_or("")));
            return out;
        }
    }
    out.root_running = first.is_some();
    let mut todo: Vec<Proc> = first.into_iter().collect();
    todo.extend(children.iter().filter_map(|c| procs.iter().find(|p| c.is(p))).cloned());
    // ended or refused: (id, start)
    let mut family: Vec<(u32, u64)> = Vec::new();
    let mut seen: Vec<(u32, u64)> = Vec::new();
    for pass in 0..PASSES {
        while !todo.is_empty() {
            // parents first, so that none starts a child again
            let mut next = Vec::new();
            for p in std::mem::take(&mut todo) {
                if seen.contains(&(p.pid, p.start)) || p.pid == std::process::id() {
                    continue;
                }
                seen.push((p.pid, p.start));
                // the sign-in starts the desktop and leaves: only ended when asked for itself
                if is_desktop(&p.image) && !root.is(&p) {
                    continue;
                }
                if let Some(why) = kill_refusal(p.pid, &p.image, &system_root) {
                    out.refused.push(format!("{} ({}): {why}", file_name(&p.image), p.pid));
                    // refusing the process asked for refuses all
                    if root.is(&p) {
                        return out;
                    }
                    continue;
                }
                if !is_desktop(&p.image) {
                    next.extend(children_of(&[(p.pid, p.start)], &procs));
                    family.push((p.pid, p.start));
                }
                match end(&p) {
                    Ok(true) => out.killed.push(p),
                    Ok(false) => {}
                    Err(e) => out.refused.push(format!("{} ({}): {e}", file_name(&p.image), p.pid)),
                }
            }
            todo = next;
        }
        if pass + 1 < PASSES && !family.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(100));
            procs = running();
            todo = children_of(&family, &procs);
        }
    }
    out
}

/// Ends exactly this process; false when it has closed meanwhile.
#[cfg(windows)]
fn end(p: &Proc) -> Result<bool, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER};
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE};
    // SAFETY: plain Win32 calls on a handle this function opens and closes
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, p.pid);
        if h.is_null() {
            let e = std::io::Error::last_os_error();
            return if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) { Ok(false) } else { Err(e.to_string()) };
        }
        // the handle holds the process: checked on it, the id cannot change under us
        let r = match details(h) {
            Some((start, _, false)) if start == p.start => {
                if TerminateProcess(h, 1) == 0 { Err(std::io::Error::last_os_error().to_string()) } else { Ok(true) }
            }
            _ => Ok(false),
        };
        CloseHandle(h);
        r
    }
}

/// Start (Unix ms), full path, and whether it has ended, of an open process.
#[cfg(windows)]
unsafe fn details(h: windows_sys::Win32::Foundation::HANDLE) -> Option<(u64, String, bool)> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetProcessTimes, QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    const ZERO: FILETIME = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    // 1601 to 1970
    const EPOCH_MS: u64 = 11_644_473_600_000;
    let (mut created, mut ended, mut kernel, mut user) = (ZERO, ZERO, ZERO, ZERO);
    if GetProcessTimes(h, &mut created, &mut ended, &mut kernel, &mut user) == 0 {
        return None;
    }
    let ticks = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let image = if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0 { String::from_utf16_lossy(&buf[..len as usize]) } else { String::new() };
    Some(((ticks(created) / 10_000).saturating_sub(EPOCH_MS), image, ticks(ended) != 0))
}

/// The running processes. One that cannot be opened (protected) has only its name and start 0.
#[cfg(windows)]
fn running() -> Vec<Proc> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let mut out = Vec::new();
    // SAFETY: plain Win32 calls on handles this function opens and closes; the entry has its size set
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut e) != 0;
        while more {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, e.th32ProcessID);
            let d = if h.is_null() { None } else { let d = details(h); CloseHandle(h); d };
            let name = String::from_utf16_lossy(&e.szExeFile[..e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len())]);
            let (start, image, ended) = d.unwrap_or_default();
            if !ended {
                out.push(Proc { pid: e.th32ProcessID, parent: e.th32ParentProcessID, start, image: if image.is_empty() { name } else { image } });
            }
            more = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    const PING: &str = r"C:\Windows\System32\PING.EXE";

    /// cmd starts a ping in the background; `wait` keeps cmd itself open.
    fn family(wait: bool) -> (std::process::Child, Proc) {
        let line = if wait { "start /b ping -n 60 127.0.0.1 >nul & ping -n 60 127.0.0.2 >nul" } else { "start /b ping -n 60 127.0.0.1 >nul" };
        let child = Command::new("cmd").args(["/c", line]).stdout(Stdio::null()).spawn().unwrap();
        // from the handle: cmd may have closed already
        let (start, ..) = unsafe { details(std::os::windows::io::AsRawHandle::as_raw_handle(&child)) }.unwrap();
        let p = Proc { pid: child.id(), parent: std::process::id(), start, image: "cmd.exe".into() };
        (child, p)
    }

    fn pings_of(pid: u32) -> Vec<Proc> {
        std::thread::sleep(std::time::Duration::from_millis(700));
        running().into_iter().filter(|p| p.parent == pid && file_name(&p.image).eq_ignore_ascii_case("ping.exe")).collect()
    }

    fn wanted(p: &Proc) -> Wanted {
        Wanted { pid: p.pid, start: Some(p.start / 1000), image: Some(p.image.clone()) }
    }

    #[test]
    fn ends_a_process_and_what_it_started() {
        let (mut cmd, p) = family(true);
        assert_eq!(pings_of(p.pid).len(), 2);
        let r = kill(&wanted(&p), &[]);
        assert_eq!((r.summary().0, r.killed.len()), ("success", 3), "{r:?}");
        assert!(pings_of(p.pid).is_empty());
        let _ = cmd.wait();
    }

    #[test]
    fn ends_what_a_closed_process_started_and_nothing_else() {
        let (mut cmd, p) = family(false);
        cmd.wait().unwrap();
        let pings = pings_of(p.pid);
        assert_eq!(pings.len(), 1);
        // the same id at another time is another process
        let other = Wanted { start: Some(pings[0].start / 1000 - 600), ..wanted(&pings[0]) };
        let r = kill(&wanted(&p), &[other]);
        assert_eq!((r.summary().0, r.killed.len()), ("gone", 0), "{r:?}");
        assert_eq!(pings_of(p.pid).len(), 1, "still running");

        let r = kill(&wanted(&p), &[Wanted { image: Some(PING.into()), ..wanted(&pings[0]) }]);
        let (status, message) = r.summary();
        assert_eq!((status, r.killed.len()), ("success", 1), "{r:?}");
        assert!(message.contains("had already closed") && message.contains("PING.EXE"), "{message}");
        assert!(pings_of(p.pid).is_empty());
    }
}
