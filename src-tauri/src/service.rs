use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::{json, Map, Value};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const SERVICE_NAME: &str = "EagleBlockerService";
pub const PIPE_NAME: &str = r"\\.\pipe\EagleBlockerService";
pub const TRUSTED_DIR: &str = r"C:\ProgramData\EagleBlocker";
const TRUSTED_FILES: [&str; 2] = ["savedPreferences.json", "blockData.json"];
const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const PIPE_SECURITY: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";
const PROTECTION_KEY: &str = "blockSettingsSwitch";
const UNLOCKED_KEY: &str = "settingsUnlocked";

pub fn rejects_weakening(old: &Map<String, Value>, new: &Map<String, Value>) -> Option<&'static str> {
    let was_on = old.get(PROTECTION_KEY).and_then(Value::as_bool).unwrap_or(false);
    let still_on = new.get(PROTECTION_KEY).and_then(Value::as_bool).unwrap_or(false);
    let unlocked = old.get(UNLOCKED_KEY).and_then(Value::as_bool).unwrap_or(false);
    if was_on && !still_on && !unlocked {
        return Some("protection cannot be turned off before the delay has finished");
    }
    None
}

pub fn client_path_allowed(client_exe: &Path, allowed_dir: &Path) -> bool {
    let normalise = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
    let client = normalise(client_exe);
    let dir = normalise(allowed_dir);
    let dir = dir.trim_end_matches('\\');
    match client.rsplit_once('\\') {
        Some((parent, _)) => parent == dir,
        None => false,
    }
}

pub struct Server {
    pipe: String,
    dir: PathBuf,
    allowed_dir: Option<PathBuf>,
    write_lock: Mutex<()>,
}

impl Server {
    pub fn new(pipe: &str, dir: &Path, allowed_dir: Option<PathBuf>) -> Server {
        Server { pipe: pipe.to_string(), dir: dir.to_path_buf(), allowed_dir, write_lock: Mutex::new(()) }
    }

    fn file_path(&self, name: &str) -> Option<PathBuf> {
        TRUSTED_FILES.contains(&name).then(|| self.dir.join(name))
    }

    fn read_trusted(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.file_path(name)?).ok()
    }

    pub fn handle(&self, request: &Value, client_exe: Option<&Path>) -> Value {
        if let Some(allowed) = &self.allowed_dir {
            let permitted = client_exe.map(|exe| client_path_allowed(exe, allowed)).unwrap_or(false);
            if !permitted {
                return json!({ "ok": false, "error": "caller is not the Eagle Blocker app" });
            }
        }
        let file = request.get("file").and_then(Value::as_str).unwrap_or("");
        if self.file_path(file).is_none() {
            return json!({ "ok": false, "error": "unknown file" });
        }
        match request.get("op").and_then(Value::as_str) {
            Some("get") => json!({ "ok": true, "content": self.read_trusted(file) }),
            Some("put") => self.put(file, request.get("content").and_then(Value::as_str).unwrap_or("")),
            _ => json!({ "ok": false, "error": "unknown operation" }),
        }
    }

    fn put(&self, file: &str, content: &str) -> Value {
        let new: Map<String, Value> = match serde_json::from_str(content) {
            Ok(map) => map,
            Err(_) => return json!({ "ok": false, "error": "content is not a JSON object" }),
        };
        let _guard = match self.write_lock.lock() {
            Ok(guard) => guard,
            Err(_) => return json!({ "ok": false, "error": "service store is busy" }),
        };
        if file == "savedPreferences.json" {
            let old = self.read_trusted(file).and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok());
            if let Some(reason) = old.as_ref().and_then(|old| rejects_weakening(old, &new)) {
                return json!({ "ok": false, "error": reason });
            }
        }
        let path = match self.file_path(file) {
            Some(path) => path,
            None => return json!({ "ok": false, "error": "unknown file" }),
        };
        let tmp = path.with_extension("tmp");
        let written = fs::create_dir_all(&self.dir)
            .and_then(|_| fs::write(&tmp, content))
            .and_then(|_| fs::rename(&tmp, &path));
        match written {
            Ok(()) => json!({ "ok": true }),
            Err(e) => json!({ "ok": false, "error": format!("could not save: {e}") }),
        }
    }

    pub fn serve(self: &Arc<Self>, stop: &Arc<AtomicBool>) -> Result<(), String> {
        while !stop.load(Ordering::SeqCst) {
            let pipe = create_pipe_instance(&self.pipe)?;
            let connected = unsafe { ConnectNamedPipe(pipe, None) };
            let ready = match connected {
                Ok(()) => true,
                Err(e) => e.code() == windows::core::HRESULT::from_win32(ERROR_PIPE_CONNECTED.0),
            };
            if stop.load(Ordering::SeqCst) || !ready {
                unsafe {
                    let _ = CloseHandle(pipe);
                }
                continue;
            }
            let server = Arc::clone(self);
            let raw = pipe.0 as usize;
            thread::spawn(move || server.serve_connection(HANDLE(raw as *mut _)));
        }
        Ok(())
    }

    fn serve_connection(&self, pipe: HANDLE) {
        let client_exe = client_image_path(pipe);
        let mut file = unsafe { fs::File::from_raw_handle(pipe.0 as RawHandle) };
        let mut line = String::new();
        let read = BufReader::new((&mut file).take(MAX_REQUEST_BYTES)).read_line(&mut line);
        let response = match read.ok().and_then(|_| serde_json::from_str::<Value>(line.trim()).ok()) {
            Some(request) => self.handle(&request, client_exe.as_deref()),
            None => json!({ "ok": false, "error": "unreadable request" }),
        };
        let _ = writeln!(file, "{response}");
        let _ = file.sync_all();
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }
}

fn create_pipe_instance(name: &str) -> Result<HANDLE, String> {
    unsafe {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(PIPE_SECURITY), SDDL_REVISION_1, &mut descriptor, None)
            .map_err(|e| format!("security descriptor: {e}"))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let pipe = CreateNamedPipeW(
            &HSTRING::from(name),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            Some(&attributes),
        );
        let _ = LocalFree(HLOCAL(descriptor.0));
        if pipe == INVALID_HANDLE_VALUE {
            return Err(format!("could not create pipe: {}", windows::core::Error::from_win32()));
        }
        Ok(pipe)
    }
}

fn client_image_path(pipe: HANDLE) -> Option<PathBuf> {
    unsafe {
        let mut pid = 0u32;
        GetNamedPipeClientProcessId(pipe, &mut pid).ok()?;
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = vec![0u16; 1024];
        let mut length = buffer.len() as u32;
        let queried = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length);
        let _ = CloseHandle(process);
        queried.ok()?;
        Some(PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize])))
    }
}

fn stop_server(pipe: &str, stop: &Arc<AtomicBool>) {
    stop.store(true, Ordering::SeqCst);
    let _ = fs::OpenOptions::new().read(true).write(true).open(pipe);
}

#[derive(Debug)]
pub enum ServiceError {
    Rejected(String),
    Unreachable(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Rejected(reason) => write!(f, "{reason}"),
            ServiceError::Unreachable(reason) => write!(f, "service unreachable: {reason}"),
        }
    }
}

pub fn request_at(pipe: &str, request: &Value) -> Result<Value, ServiceError> {
    let mut last = String::from("no attempt made");
    for _ in 0..6 {
        match fs::OpenOptions::new().read(true).write(true).open(pipe) {
            Ok(mut file) => {
                writeln!(file, "{request}").map_err(|e| ServiceError::Unreachable(e.to_string()))?;
                let mut line = String::new();
                BufReader::new(file).read_line(&mut line).map_err(|e| ServiceError::Unreachable(e.to_string()))?;
                return serde_json::from_str(line.trim()).map_err(|e| ServiceError::Unreachable(format!("bad reply: {e}")));
            }
            Err(e) => {
                last = e.to_string();
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Err(ServiceError::Unreachable(last))
}

pub fn get_from(pipe: &str, file: &str) -> Result<Option<String>, ServiceError> {
    let reply = request_at(pipe, &json!({ "op": "get", "file": file }))?;
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(ServiceError::Rejected(reply.get("error").and_then(Value::as_str).unwrap_or("refused").to_string()));
    }
    Ok(reply.get("content").and_then(Value::as_str).map(str::to_string))
}

pub fn put_to(pipe: &str, file: &str, content: &str) -> Result<(), ServiceError> {
    let reply = request_at(pipe, &json!({ "op": "put", "file": file, "content": content }))?;
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    Err(ServiceError::Rejected(reply.get("error").and_then(Value::as_str).unwrap_or("refused").to_string()))
}

pub fn tracks(file: &str) -> bool {
    TRUSTED_FILES.contains(&file)
}

pub fn installed() -> bool {
    if cfg!(test) {
        return false;
    }
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS))
        .is_ok()
}

pub fn get(file: &str) -> Result<Option<String>, ServiceError> {
    get_from(PIPE_NAME, file)
}

pub fn put(file: &str, content: &str) -> Result<(), ServiceError> {
    put_to(PIPE_NAME, file, content)
}

#[derive(Debug, PartialEq)]
pub enum Condition {
    Missing,
    Stopped,
    Running,
}

pub fn state() -> Condition {
    if cfg!(test) {
        return Condition::Missing;
    }
    let opened = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|manager| manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS));
    match opened.and_then(|service| service.query_status()) {
        Ok(status) if status.current_state == ServiceState::Running => Condition::Running,
        Ok(_) => Condition::Stopped,
        Err(_) => Condition::Missing,
    }
}

pub fn protected_install_path_in(exe: &Path, roots: &[String]) -> bool {
    let exe = exe.to_string_lossy().to_lowercase().replace('/', "\\");
    roots.iter().any(|root| {
        let root = root.to_lowercase().replace('/', "\\");
        let root = root.trim_end_matches('\\');
        !root.is_empty() && exe.starts_with(&format!("{root}\\"))
    })
}

pub fn protected_install_path(exe: &Path) -> bool {
    let roots: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .collect();
    protected_install_path_in(exe, &roots)
}

pub fn action_for(exe: &Path, state: &Condition, roots: &[String]) -> Option<(String, String)> {
    if !protected_install_path_in(exe, roots) {
        return None;
    }
    match state {
        Condition::Missing => Some((exe.to_string_lossy().to_string(), "--install-service".to_string())),
        Condition::Stopped => Some(("sc.exe".to_string(), format!("start {SERVICE_NAME}"))),
        Condition::Running => None,
    }
}

pub fn install_service(exe: &Path) -> Result<(), String> {
    if !protected_install_path(exe) {
        return Err("the service can only be installed from a Program Files folder, which normal users cannot change".to_string());
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| format!("could not open the service manager: {e}"))?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("Eagle Blocker Service"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        launch_arguments: vec![OsString::from("--service")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = manager
        .create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)
        .map_err(|e| format!("could not create the service: {e}"))?;
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(1) };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })
        .map_err(|e| format!("could not set the restart actions: {e}"))?;
    service.set_failure_actions_on_non_crash_failures(true).map_err(|e| format!("could not set failure handling: {e}"))?;
    service.start::<&str>(&[]).map_err(|e| format!("could not start the service: {e}"))
}

pub fn remove_service() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("could not open the service: {e}"))?;
    let _ = service.stop();
    thread::sleep(Duration::from_secs(2));
    service.delete().map_err(|e| format!("could not delete the service: {e}"))
}

pub fn remove_trusted_data() {
    let _ = fs::remove_dir_all(TRUSTED_DIR);
}

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run() {
        let _ = fs::write(Path::new(TRUSTED_DIR).join("service-error.txt"), e);
    }
}

fn run() -> Result<(), String> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handler = move |control| match control {
        ServiceControl::Stop => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, handler).map_err(|e| e.to_string())?;
    let status = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status_handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP)).map_err(|e| e.to_string())?;

    let dir = PathBuf::from(TRUSTED_DIR);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = Command::new("icacls")
        .arg(&dir)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        .output();

    let exe_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    let server = Arc::new(Server::new(PIPE_NAME, &dir, exe_dir));
    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let (server, stop) = (Arc::clone(&server), Arc::clone(&stop));
        thread::spawn(move || server.serve(&stop))
    };

    let _ = stop_rx.recv();
    stop_server(PIPE_NAME, &stop);
    let _ = worker.join();
    status_handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty())).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs(on: bool, unlocked: bool) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert(PROTECTION_KEY.to_string(), Value::Bool(on));
        map.insert(UNLOCKED_KEY.to_string(), Value::Bool(unlocked));
        map
    }

    #[test]
    fn turning_protection_off_needs_the_unlock() {
        assert!(rejects_weakening(&prefs(true, false), &prefs(false, false)).is_some());
        assert!(rejects_weakening(&prefs(true, true), &prefs(false, false)).is_none());
        assert!(rejects_weakening(&prefs(false, false), &prefs(false, false)).is_none());
        assert!(rejects_weakening(&prefs(false, false), &prefs(true, false)).is_none());
        assert!(rejects_weakening(&prefs(true, false), &Map::new()).is_some());
    }

    #[test]
    fn only_programs_in_the_service_folder_are_accepted() {
        let dir = Path::new(r"C:\Program Files\EagleBlocker");
        assert!(client_path_allowed(Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe"), dir));
        assert!(client_path_allowed(Path::new(r"c:\program files\eagleblocker\EagleBlocker.exe"), dir));
        assert!(!client_path_allowed(Path::new(r"C:\Users\someone\eagleblocker.exe"), dir));
        assert!(!client_path_allowed(Path::new(r"C:\Program Files\EagleBlocker\sub\eagleblocker.exe"), dir));
        assert!(!client_path_allowed(Path::new(r"C:\Program Files\EagleBlockerEvil\eagleblocker.exe"), dir));
    }

    #[test]
    fn the_service_is_only_installed_from_program_files() {
        let roots = vec![r"C:\Program Files".to_string(), r"C:\Program Files (x86)\".to_string()];
        let installed = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let in_appdata = Path::new(r"C:\Users\someone\AppData\Local\eagleblocker\eagleblocker.exe");
        let lookalike = Path::new(r"C:\Program Files Evil\eagleblocker.exe");
        assert!(protected_install_path_in(installed, &roots));
        assert!(protected_install_path_in(Path::new(r"c:\program files (x86)\EagleBlocker\eagleblocker.exe"), &roots));
        assert!(!protected_install_path_in(in_appdata, &roots));
        assert!(!protected_install_path_in(lookalike, &roots));
        assert!(!protected_install_path_in(installed, &[]));
        assert!(!protected_install_path_in(installed, &[String::new()]));
    }

    #[test]
    fn app_launch_installs_or_starts_the_service_only_for_installed_copies() {
        let roots = vec![r"C:\Program Files".to_string()];
        let installed = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let dev = Path::new(r"C:\Users\someone\eagleBlockerTauri\src-tauri\target\debug\eagleblocker.exe");
        assert_eq!(
            action_for(installed, &Condition::Missing, &roots),
            Some((installed.to_string_lossy().to_string(), "--install-service".to_string()))
        );
        assert_eq!(
            action_for(installed, &Condition::Stopped, &roots),
            Some(("sc.exe".to_string(), format!("start {SERVICE_NAME}")))
        );
        assert_eq!(action_for(installed, &Condition::Running, &roots), None);
        assert_eq!(action_for(dev, &Condition::Missing, &roots), None);
        assert_eq!(action_for(dev, &Condition::Stopped, &roots), None);
    }

    #[test]
    fn unknown_files_and_bad_content_are_refused() {
        let dir = std::env::temp_dir().join(format!("eagle-service-unit-{}", std::process::id()));
        let server = Server::new(r"\\.\pipe\unused", &dir, None);
        assert_eq!(server.handle(&json!({ "op": "get", "file": "../secret.txt" }), None)["ok"], false);
        assert_eq!(server.handle(&json!({ "op": "put", "file": "savedPreferences.json", "content": "not json" }), None)["ok"], false);
        assert_eq!(server.handle(&json!({ "op": "delete", "file": "savedPreferences.json" }), None)["ok"], false);
        let strangers = Server::new(r"\\.\pipe\unused", &dir, Some(PathBuf::from(r"C:\Program Files\EagleBlocker")));
        let from_elsewhere = strangers.handle(&json!({ "op": "get", "file": "savedPreferences.json" }), Some(Path::new(r"C:\Temp\x.exe")));
        assert_eq!(from_elsewhere["ok"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_pipe_keeps_the_settings_and_blocks_weakening() {
        let pipe = format!(r"\\.\pipe\EagleBlockerTest{}", std::process::id());
        let dir = std::env::temp_dir().join(format!("eagle-service-pipe-{}", std::process::id()));
        let server = Arc::new(Server::new(&pipe, &dir, None));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (server, stop) = (Arc::clone(&server), Arc::clone(&stop));
            thread::spawn(move || server.serve(&stop))
        };

        let on = serde_json::to_string(&prefs(true, false)).unwrap();
        let off = serde_json::to_string(&prefs(false, false)).unwrap();
        let unlocked = serde_json::to_string(&prefs(true, true)).unwrap();
        let unlocked_off = serde_json::to_string(&prefs(false, true)).unwrap();

        assert_eq!(get_from(&pipe, "savedPreferences.json").unwrap(), None);
        put_to(&pipe, "savedPreferences.json", &on).unwrap();
        assert_eq!(get_from(&pipe, "savedPreferences.json").unwrap().as_deref(), Some(on.as_str()));
        assert!(matches!(put_to(&pipe, "savedPreferences.json", &off), Err(ServiceError::Rejected(_))));
        assert_eq!(get_from(&pipe, "savedPreferences.json").unwrap().as_deref(), Some(on.as_str()));
        put_to(&pipe, "savedPreferences.json", &unlocked).unwrap();
        put_to(&pipe, "savedPreferences.json", &unlocked_off).unwrap();
        assert_eq!(get_from(&pipe, "savedPreferences.json").unwrap().as_deref(), Some(unlocked_off.as_str()));
        put_to(&pipe, "blockData.json", "{\"apps\":[]}").unwrap();

        stop_server(&pipe, &stop);
        worker.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(get_from(&pipe, "savedPreferences.json"), Err(ServiceError::Unreachable(_))));
    }
}
