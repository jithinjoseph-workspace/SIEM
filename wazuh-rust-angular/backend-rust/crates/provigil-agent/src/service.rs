//! Native Windows Service Integration.
//!
//! Provides Windows Service registration, lifecycle control, and SCM
//! (Service Control Manager) dispatching using `windows-service`.
//!
//! 100% clean-room Rust implementation (zero GPL derivation).

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use tracing::{error, info};

#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

pub const SERVICE_NAME: &str = "ProVigilSvc";
pub const SERVICE_DISPLAY_NAME: &str = "ProVigil Security Agent";
pub const SERVICE_DESCRIPTION: &str = "ProVigil Endpoint Detection, Response, and Telemetry Agent";

pub static RUNNING: AtomicBool = AtomicBool::new(true);

/// Windows starts the agent again 5 s, 10 s, then 60 s after it crashes or stops on its own
/// (not on a requested stop); the count resets after a day.
#[cfg(windows)]
const RECOVERY_ACTIONS: &str = "restart/5000/restart/10000/restart/60000";

/// The recovery actions cover a crash, never a start that timed out: on a PC busy at boot Windows
/// gives up after 30-45 s and the agent stays off. This task starts it again, only in the first
/// hour after a boot, so an administrator's later stop stays a stop.
#[cfg(windows)]
const BOOT_TASK: &str = "ProVigil agent boot check";
/// In the task's description: a task without it (an older definition) is registered again.
#[cfg(windows)]
const BOOT_TASK_VERSION: &str = "ProVigil boot check 1";

/// The task, as Task Scheduler XML. It deletes itself when the service is gone (any uninstaller).
#[cfg(windows)]
fn boot_task_xml() -> String {
    format!(
        r#"<?xml version="1.0"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{BOOT_TASK_VERSION}: starts the ProVigil agent when it did not start with Windows.</Description></RegistrationInfo>
  <Triggers><BootTrigger><Repetition><Interval>PT5M</Interval><Duration>PT1H</Duration></Repetition><Delay>PT3M</Delay></BootTrigger></Triggers>
  <Principals><Principal id="A"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT4M</ExecutionTimeLimit></Settings>
  <Actions Context="A"><Exec><Command>%SystemRoot%\System32\cmd.exe</Command><Arguments>/d /c "%SystemRoot%\System32\sc.exe query {SERVICE_NAME} &gt;nul || (%SystemRoot%\System32\schtasks.exe /Delete /F /TN "{BOOT_TASK}" &amp; exit) &amp; %SystemRoot%\System32\sc.exe start {SERVICE_NAME}"</Arguments></Exec></Actions>
</Task>
"#
    )
}

/// Registers the boot task when it is missing or older.
#[cfg(windows)]
fn ensure_boot_task() -> Result<(), String> {
    let schtasks = |args: &[&str]| std::process::Command::new("schtasks.exe").args(args).output().map_err(|e| e.to_string());
    let found = schtasks(&["/Query", "/TN", BOOT_TASK, "/XML"])?;
    if found.status.success() && String::from_utf8_lossy(&found.stdout).contains(BOOT_TASK_VERSION) {
        return Ok(());
    }
    // in the agent's own folder: only administrators can write there, the task runs as SYSTEM
    let file = std::env::current_dir().map_err(|e| e.to_string())?.join("data").join("boot-check.xml");
    std::fs::write(&file, boot_task_xml()).map_err(|e| e.to_string())?;
    let made = schtasks(&["/Create", "/F", "/TN", BOOT_TASK, "/XML", &file.to_string_lossy()]);
    let _ = std::fs::remove_file(&file);
    let made = made?;
    if !made.status.success() {
        return Err(String::from_utf8_lossy(&made.stderr).trim().to_string());
    }
    info!("Boot check registered: Windows starts the agent again when it did not start with the PC");
    Ok(())
}

#[cfg(windows)]
define_windows_service!(ffi_service_main, win_service_main);

#[cfg(windows)]
pub fn run_service_dispatcher() -> Result<(), windows_service::Error> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

#[cfg(windows)]
pub fn win_service_main(_arguments: Vec<OsString>) {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let _ = std::env::set_current_dir(parent);
        }
    }
    if let Err(e) = run_service_internal() {
        error!("Windows Service encountered error: {:?}", e);
    }
}

#[cfg(windows)]
fn run_service_internal() -> Result<(), windows_service::Error> {
    // the handle is set once registered; the handler reports STOP_PENDING through it
    let handle: std::sync::Arc<std::sync::OnceLock<service_control_handler::ServiceStatusHandle>> = Default::default();
    let h = handle.clone();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!("Windows Service Stop/Shutdown received. Flagging graceful termination.");
                if let Some(h) = h.get() {
                    let _ = h.set_service_status(stop_pending());
                }
                request_stop();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    let _ = handle.set(status_handle);

    // Report RUNNING to Windows Service Control Manager
    let running_status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status_handle.set_service_status(running_status)?;

    info!("ProVigil Windows Agent service is now in RUNNING state.");
    // here, not in the installers: the MSI, the scripts and upgrades of older agents all get it
    std::thread::spawn(|| {
        if let Err(e) = ensure_boot_task() {
            tracing::warn!(error = %e, "Boot check not registered");
        }
    });

    // Run the agent async loop in a dedicated multi-threaded runtime
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();

    if let Ok(runtime) = rt {
        runtime.block_on(async {
            if let Err(e) = crate::run_agent_pipeline().await {
                error!("Agent pipeline error: {:?}", e);
            }
        });
        // a plain drop waits forever for a task blocked in a system call (an event channel read):
        // the service then never stops and a restart hangs
        let t = std::time::Instant::now();
        runtime.shutdown_timeout(Duration::from_secs(10));
        if t.elapsed() >= Duration::from_secs(10) {
            tracing::warn!(running = ?crate::still_running(), "Stop: work still running after 10 s, ended with the process");
        }
    }

    // Report STOPPED to Windows Service Control Manager
    let stopped_status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    let _ = status_handle.set_service_status(stopped_status);

    info!("ProVigil Windows Agent service stopped.");
    // threads still blocked must not keep the process (and its handles) alive after STOPPED
    std::process::exit(0)
}

#[cfg(not(windows))]
pub fn run_service_dispatcher() -> Result<(), String> {
    Err("Windows Service can only run on Windows".into())
}

#[cfg(windows)]
pub fn install_service() -> Result<(), String> {
    use std::process::Command;
    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\" --service", exe_path.display());

    info!("Installing ProVigil Windows Service...");

    // sc.exe directly (no cmd.exe): Rust quotes each argument, so the quoted path survives
    let sc = |verb: &str| {
        Command::new("sc.exe")
            .args([verb, SERVICE_NAME, "binPath=", &bin_path, "start=", "auto", "obj=", "LocalSystem", "DisplayName=", SERVICE_DISPLAY_NAME])
            .output()
            .map_err(|e| format!("Failed to execute sc {verb}: {e}"))
    };
    let mut output = sc("create")?;
    // 1073: the service exists (a re-install): point it at this exe instead
    if output.status.code() == Some(1073) {
        let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
        output = sc("config")?;
    }

    let out_str = String::from_utf8_lossy(&output.stdout).to_string();
    let err_str = String::from_utf8_lossy(&output.stderr).to_string();

    if output.status.success() {
        info!("ProVigil Windows Service registered successfully.");
        let _ = Command::new("sc.exe").args(["description", SERVICE_NAME, SERVICE_DESCRIPTION]).output();
        let _ = Command::new("sc.exe").args(["failure", SERVICE_NAME, "reset=", "86400", "actions=", RECOVERY_ACTIONS]).output();
        let _ = Command::new("sc.exe").args(["failureflag", SERVICE_NAME, "1"]).output();
        return Ok(());
    }

    // 2. Fallback: PowerShell New-Service
    let ps_cmd = format!(
        "New-Service -Name '{}' -BinaryPathName '{}' -DisplayName '{}' -Description '{}' -StartupType Automatic",
        SERVICE_NAME,
        bin_path.replace('"', "`\""),
        SERVICE_DISPLAY_NAME,
        SERVICE_DESCRIPTION,
    );

    let ps_res = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
        .output();

    if let Ok(ref out) = ps_res {
        if out.status.success() {
            info!("ProVigil Windows Service installed successfully via New-Service.");
            return Ok(());
        }
    }

    Err(format!("{err_str} {out_str}").trim().to_string())
}

#[cfg(not(windows))]
pub fn install_service() -> Result<(), String> {
    Err("Windows Service can only be installed on Windows".into())
}

#[cfg(windows)]
pub fn uninstall_service() -> Result<(), String> {
    use std::process::Command;
    info!("Uninstalling ProVigil Windows Service...");

    let _ = Command::new("sc.exe").args(["stop", SERVICE_NAME]).output();
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &format!("Stop-Service -Name '{}' -Force -ErrorAction SilentlyContinue; Remove-Service -Name '{}' -ErrorAction SilentlyContinue", SERVICE_NAME, SERVICE_NAME)])
        .output();
    let _ = Command::new("sc.exe").args(["delete", SERVICE_NAME]).output();
    let _ = Command::new("schtasks.exe").args(["/Delete", "/F", "/TN", BOOT_TASK]).output();

    info!("ProVigil Windows Service uninstalled successfully.");
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall_service() -> Result<(), String> {
    Err("Windows Service can only be uninstalled on Windows".into())
}

#[cfg(windows)]
pub fn query_service_status() -> Result<String, String> {
    use std::process::Command;
    let output = Command::new("sc")
        .args(["query", SERVICE_NAME])
        .output()
        .map_err(|e| format!("Failed to query service: {e}"))?;

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(not(windows))]
pub fn query_service_status() -> Result<String, String> {
    Ok("Status: Not applicable (Non-Windows host)".into())
}

/// STOP_PENDING with time for the pipeline (up to ~15 s) and the runtime (10 s) to end.
#[cfg(windows)]
fn stop_pending() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(30),
        process_id: None,
    }
}

pub fn request_stop() {
    RUNNING.store(false, Ordering::SeqCst);
}

pub fn is_running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    /// The XML is well formed (its `&`, `>` escaped) and runs only after a boot, as SYSTEM.
    #[cfg(windows)]
    #[test]
    fn boot_task_is_valid() {
        let xml = super::boot_task_xml();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("t.xml");
        std::fs::write(&f, &xml).unwrap();
        let script = format!("$x = [xml](Get-Content -Raw '{}'); $x.Task.Triggers.ChildNodes.Name; $x.Task.Principals.Principal.UserId; $x.Task.Actions.Exec.Arguments", f.display());
        let o = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", &script]).output().unwrap();
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(out.contains("BootTrigger") && out.contains("S-1-5-18"), "{out} {}", String::from_utf8_lossy(&o.stderr));
        assert!(out.contains(r"sc.exe query ProVigilSvc >nul || (") && out.contains(r"& %SystemRoot%\System32\sc.exe start ProVigilSvc"), "{out}");
    }

    /// The installed service has the recovery actions `install_service` sets, read back with
    /// `sc qfailure` (needs the agent installed; changes nothing).
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn installed_service_restarts_on_failure() {
        use super::*;
        let sc = |verb: &str| String::from_utf8_lossy(&std::process::Command::new("sc.exe").args([verb, SERVICE_NAME]).output().unwrap().stdout).into_owned();
        let failure = sc("qfailure");
        assert!(failure.contains("RESET_PERIOD (in seconds)    : 86400"), "{failure}");
        for delay in RECOVERY_ACTIONS.split('/').skip(1).step_by(2) {
            assert!(failure.contains(&format!("RESTART -- Delay = {delay} milliseconds")), "{failure}");
        }
        let flag = sc("qfailureflag");
        assert!(flag.contains("FAILURE_ACTIONS_ON_NONCRASH_FAILURES:  TRUE"), "{flag}");
    }
}
