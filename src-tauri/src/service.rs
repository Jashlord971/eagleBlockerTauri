use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use crate::firewall_sync::Syncer;
use crate::guardian;
use crate::pc_account;
use crate::safe_mode;
use crate::uninstall_listing;
use crate::vpn_adapters::{self, Adapter};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::Foundation::BOOL;
use windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken};
#[cfg(not(test))]
use windows::Win32::System::RemoteDesktop::WTSLogoffSession;
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, OpenProcess, QueryFullProcessImageNameW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};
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
const PROTECTION_KEY: &str = crate::CONTENT_KEY;
const UNLOCKED_KEY: &str = "settingsUnlocked";
const PROTECTED_SWITCHES: [(&str, &str); 5] = [
    (crate::SERVICE_KEY, crate::SERVICE_UNLOCKED),
    (PROTECTION_KEY, UNLOCKED_KEY),
    (crate::PROTECTIVE_DNS_KEY, "dnsUnlocked"),
    (crate::WATCHDOG_KEY, "watchdogUnlocked"),
    (crate::SCREEN_KEY, "screenCaptureUnlocked"),
];
const BLOCK_LISTS: [(&str, &str); 2] = [
    ("blockedApps", "allowedForUnblockApps"),
    ("blockedWebsites", "allowedForUnblockWebsites"),
];
const DELAY_KEY: &str = "delayTimeOut";
const DELAY_UNLOCKED_KEY: &str = "delayUnlocked";
const DEFAULT_DELAY_MS: u64 = 180_000;

pub fn rejects_weakening(old: &Map<String, Value>, new: &Map<String, Value>) -> Option<&'static str> {
    let flag = |map: &Map<String, Value>, key: &str| map.get(key).and_then(Value::as_bool).unwrap_or(false);
    if !crate::signed_out(old) && crate::signed_out(new) && !flag(old, crate::LOGOUT_UNLOCKED) && delay_of(Some(old)) != 0 {
        return Some("protection cannot be paused without logging out");
    }
    for (switch, unlock) in PROTECTED_SWITCHES {
        if flag(old, switch) && !flag(new, switch) && !flag(old, unlock) {
            return Some("protection cannot be turned off before the delay has finished");
        }
    }
    if delay_of(Some(new)) < delay_of(Some(old)) && !flag(old, DELAY_UNLOCKED_KEY) {
        return Some("the delay cannot be shortened before the countdown has finished");
    }
    if crate::overlay_guard::shortened_without_unlock(old, new) {
        return Some("the overlay timeout cannot be shortened before the countdown has finished");
    }
    None
}

pub fn delay_of(prefs: Option<&Map<String, Value>>) -> u64 {
    prefs
        .and_then(|prefs| prefs.get(DELAY_KEY))
        .and_then(|value| value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok())))
        .unwrap_or(DEFAULT_DELAY_MS)
}

fn list_entries(data: &Map<String, Value>, key: &str) -> Vec<String> {
    data.get(key)
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    entry
                        .as_str()
                        .or_else(|| entry.get("processName").and_then(Value::as_str))
                        .unwrap_or_default()
                        .trim()
                        .to_lowercase()
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn rejects_unblocking(old: &Map<String, Value>, new: &Map<String, Value>, delay: u64) -> Option<&'static str> {
    if delay == 0 {
        return None;
    }
    for (blocked, allowed) in BLOCK_LISTS {
        let kept = list_entries(new, blocked);
        let permitted = list_entries(old, allowed);
        let removed_early = list_entries(old, blocked).iter().any(|entry| !kept.contains(entry) && !permitted.contains(entry));
        if removed_early {
            return Some("a blocked item cannot be removed before the delay has finished");
        }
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

#[cfg(not(test))]
fn default_syncer() -> Syncer {
    Syncer::real()
}

#[cfg(test)]
struct IdleMachine;

#[cfg(test)]
impl crate::firewall_sync::Machine for IdleMachine {
    fn run_script(&self, _script: &str) -> Result<(), String> {
        Ok(())
    }

    fn dns_servers(&self) -> Vec<std::net::IpAddr> {
        Vec::new()
    }
}

#[cfg(test)]
fn default_syncer() -> Syncer {
    Syncer::new(Box::new(IdleMachine))
}

pub trait TrustedStore: Send + Sync {
    fn read(&self, name: &str) -> Option<String>;
    fn write(&self, name: &str, content: &str) -> std::io::Result<()>;
}

struct DiskStore {
    dir: PathBuf,
}

impl TrustedStore for DiskStore {
    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.join(name)).ok()
    }

    fn write(&self, name: &str, content: &str) -> std::io::Result<()> {
        let path = self.dir.join(name);
        let tmp = path.with_extension("tmp");
        fs::create_dir_all(&self.dir)?;
        fs::write(&tmp, content)?;
        fs::rename(&tmp, &path)
    }
}

const ADAPTER_VARIABLE: &str = "EAGLE_ADAPTER";
const NO_WINDOW: u32 = 0x0800_0000;

pub trait AdapterControl: Send + Sync {
    fn active(&self) -> Vec<Adapter>;
    fn disable(&self, name: &str) -> Result<(), String>;
}

struct RealAdapterControl;

impl AdapterControl for RealAdapterControl {
    fn active(&self) -> Vec<Adapter> {
        vpn_adapters::active_vpn_adapters(&vpn_adapters::RealAdapterSource)
    }

    fn disable(&self, name: &str) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        let (program, args) = disable_adapter_command();
        let status = Command::new(program)
            .args(args)
            .env(ADAPTER_VARIABLE, name)
            .creation_flags(NO_WINDOW)
            .status()
            .map_err(|e| format!("could not run the adapter command: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("the adapter could not be turned off (exit code {:?})", status.code()))
        }
    }
}

pub fn disable_adapter_command() -> (String, Vec<String>) {
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $found = Get-NetAdapter -IncludeHidden | Where-Object {{ $_.Name -ceq $env:{ADAPTER_VARIABLE} }}; if (-not $found) {{ exit 2 }}; $found | Disable-NetAdapter -Confirm:$false"
    );
    (
        "powershell".to_string(),
        vec!["-NoProfile".to_string(), "-NonInteractive".to_string(), "-Command".to_string(), script],
    )
}

pub struct Server {
    pipe: String,
    store: Box<dyn TrustedStore>,
    allowed_dir: Option<PathBuf>,
    write_lock: Mutex<()>,
    adapters: Box<dyn AdapterControl>,
    firewall: Syncer,
    firewall_wake: Mutex<Option<mpsc::Sender<()>>>,
    accounts: Box<dyn guardian::Accounts + Send + Sync>,
    remote: Remote,
    guardian_lock: Mutex<()>,
    pc: Box<dyn crate::admin::Pc>,
    admin_lock: Mutex<()>,
    sign_out: SignOut,
}

type Remote = Box<dyn Fn(String) -> Box<dyn guardian::Server> + Send + Sync>;

type SignOut = Box<dyn Fn(u32, Duration) + Send + Sync>;

const SIGN_OUT_AFTER: Duration = Duration::from_secs(60);

#[cfg(not(test))]
fn default_sign_out() -> SignOut {
    Box::new(|session, wait| {
        thread::spawn(move || {
            thread::sleep(wait);
            if let Err(error) = unsafe { WTSLogoffSession(HANDLE::default(), session, false) } {
                eprintln!("sign out of session {session}: {error}");
            }
        });
    })
}

#[cfg(test)]
fn default_sign_out() -> SignOut {
    Box::new(|_, _| {})
}

#[cfg(not(test))]
fn default_accounts() -> Box<dyn guardian::Accounts + Send + Sync> {
    Box::new(crate::guardian_windows::WindowsAccounts)
}

#[cfg(test)]
fn default_accounts() -> Box<dyn guardian::Accounts + Send + Sync> {
    Box::new(guardian::Untouchable)
}

#[cfg(not(test))]
fn default_pc() -> Box<dyn crate::admin::Pc> {
    Box::new(crate::admin::RealPc::for_service())
}

#[cfg(test)]
fn default_pc() -> Box<dyn crate::admin::Pc> {
    Box::new(crate::admin::Untouchable)
}

fn default_remote() -> Remote {
    Box::new(|id_token| Box::new(guardian::Function { id_token }))
}

struct GuardianStore<'a>(&'a dyn TrustedStore);

impl guardian::Store for GuardianStore<'_> {
    fn load(&self) -> Option<guardian::State> {
        serde_json::from_str(&self.0.read(guardian::STATE_FILE)?).ok()
    }

    fn save(&self, state: &guardian::State) -> Result<(), String> {
        let content = serde_json::to_string(state).map_err(|e| e.to_string())?;
        self.0.write(guardian::STATE_FILE, &content).map_err(|e| e.to_string())
    }

    fn clear(&self) -> Result<(), String> {
        self.0.write(guardian::STATE_FILE, "").map_err(|e| e.to_string())
    }
}

impl Server {
    pub fn new(pipe: &str, dir: &Path, allowed_dir: Option<PathBuf>) -> Server {
        Server::with_store(pipe, Box::new(DiskStore { dir: dir.to_path_buf() }), allowed_dir)
    }

    pub fn with_store(pipe: &str, store: Box<dyn TrustedStore>, allowed_dir: Option<PathBuf>) -> Server {
        Server {
            pipe: pipe.to_string(),
            store,
            allowed_dir,
            write_lock: Mutex::new(()),
            adapters: Box::new(RealAdapterControl),
            firewall: default_syncer(),
            firewall_wake: Mutex::new(None),
            accounts: default_accounts(),
            remote: default_remote(),
            guardian_lock: Mutex::new(()),
            pc: default_pc(),
            admin_lock: Mutex::new(()),
            sign_out: default_sign_out(),
        }
    }

    #[cfg(test)]
    pub fn with_sign_out(mut self, sign_out: SignOut) -> Server {
        self.sign_out = sign_out;
        self
    }

    #[cfg(test)]
    pub fn with_pc(mut self, pc: Box<dyn crate::admin::Pc>) -> Server {
        self.pc = pc;
        self
    }

    fn admin(&self, request: &Value) -> Value {
        let Ok(task) = serde_json::from_value::<crate::admin::Task>(request["task"].clone()) else {
            return json!({ "ok": false, "error": "unknown task" });
        };
        let Ok(_guard) = self.admin_lock.lock() else {
            return json!({ "ok": false, "error": "service is busy" });
        };
        let stored = |name: &str| {
            self.read_trusted(name)
                .and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok())
                .unwrap_or_default()
        };
        match crate::admin::perform(&task, &stored("savedPreferences.json"), &stored("blockData.json"), self.pc.as_ref()) {
            Ok(()) => json!({ "ok": true }),
            Err(error) => json!({ "ok": false, "error": error }),
        }
    }

    #[cfg(test)]
    pub fn with_guardian(mut self, accounts: Box<dyn guardian::Accounts + Send + Sync>, remote: Remote) -> Server {
        self.accounts = accounts;
        self.remote = remote;
        self
    }

    fn guardian(&self, op: &str, request: &Value, user_sid: Option<&str>) -> Value {
        let Ok(_guard) = self.guardian_lock.lock() else {
            return json!({ "ok": false, "error": "service store is busy" });
        };
        let token = request.get("token").and_then(Value::as_str).unwrap_or("").to_string();
        let preferences = self
            .read_trusted("savedPreferences.json")
            .and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok());
        guardian::perform(
            op,
            self.accounts.as_ref(),
            (self.remote)(token).as_ref(),
            &GuardianStore(self.store.as_ref()),
            user_sid,
            delay_of(preferences.as_ref()),
            guardian::new_password,
        )
    }

    pub fn run_firewall_in_background(&self) -> mpsc::Receiver<()> {
        let (wake, signals) = mpsc::channel();
        if let Ok(mut slot) = self.firewall_wake.lock() {
            *slot = Some(wake);
        }
        signals
    }

    fn firewall_changed(&self) {
        let woke = self
            .firewall_wake
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(|wake| wake.send(()).is_ok()))
            .unwrap_or(false);
        if woke {
            return;
        }
        if let Err(reason) = self.sync_firewall() {
            let _ = fs::write(Path::new(TRUSTED_DIR).join("firewall-error.txt"), reason);
        }
    }

    #[cfg(test)]
    pub fn with_adapter_control(mut self, adapters: Box<dyn AdapterControl>) -> Server {
        self.adapters = adapters;
        self
    }

    #[cfg(test)]
    pub fn with_firewall_machine(mut self, machine: Box<dyn crate::firewall_sync::Machine>) -> Server {
        self.firewall = Syncer::new(machine);
        self
    }

    pub fn sync_firewall(&self) -> Result<bool, String> {
        let preferences = self
            .read_trusted("savedPreferences.json")
            .and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok())
            .unwrap_or_default();
        self.firewall.sync(&preferences)
    }

    fn disable_vpn_adapters(&self) -> Value {
        let mut disabled = 0usize;
        let mut failures = Vec::new();
        for adapter in self.adapters.active() {
            match self.adapters.disable(&adapter.name) {
                Ok(()) => disabled += 1,
                Err(reason) => failures.push(reason),
            }
        }
        if failures.is_empty() {
            json!({ "ok": true, "disabled": disabled })
        } else {
            json!({ "ok": false, "disabled": disabled, "error": failures.join("; ") })
        }
    }

    fn read_trusted(&self, name: &str) -> Option<String> {
        if !tracks(name) {
            return None;
        }
        self.store.read(name)
    }

    pub fn handle(&self, request: &Value, client_exe: Option<&Path>) -> Value {
        self.handle_from(request, client_exe, None)
    }

    pub fn handle_client(&self, request: &Value, client_exe: Option<&Path>, user_sid: Option<&str>, session: Option<u32>) -> Value {
        let mut response = self.handle_from(request, client_exe, user_sid);
        let locked = request.get("op").and_then(Value::as_str).and_then(|op| op.strip_prefix(guardian::PREFIX)) == Some("setup")
            && response.get("ok") == Some(&Value::Bool(true));
        if let Some(session) = session.filter(|session| locked && *session != 0) {
            (self.sign_out)(session, SIGN_OUT_AFTER);
            response["signOutInMs"] = json!(SIGN_OUT_AFTER.as_millis() as u64);
        }
        response
    }

    pub fn handle_from(&self, request: &Value, client_exe: Option<&Path>, user_sid: Option<&str>) -> Value {
        if let Some(allowed) = &self.allowed_dir {
            let permitted = client_exe.map(|exe| client_path_allowed(exe, allowed)).unwrap_or(false);
            if !permitted {
                return json!({ "ok": false, "error": "caller is not the Eagle Blocker app" });
            }
        }
        if request.get("op").and_then(Value::as_str) == Some("disable_vpn_adapters") {
            return self.disable_vpn_adapters();
        }
        if request.get("op").and_then(Value::as_str) == Some(pc_account::OP) {
            let users = pc_account::users_folder();
            let profiles = if cfg!(test) { Vec::new() } else { pc_account::profiles(&users) };
            return pc_account::perform(request, &users, &profiles, &crate::RealMachine);
        }
        if let Some(op) = request.get("op").and_then(Value::as_str).filter(|op| op.starts_with(guardian::PREFIX)) {
            return self.guardian(op, request, user_sid);
        }
        if request.get("op").and_then(Value::as_str) == Some(crate::admin::OP) {
            return self.admin(request);
        }
        let file = request.get("file").and_then(Value::as_str).unwrap_or("");
        if !tracks(file) {
            return json!({ "ok": false, "error": "unknown file" });
        }
        match request.get("op").and_then(Value::as_str) {
            Some("get") => json!({ "ok": true, "content": self.read_trusted(file) }),
            Some("put") => {
                let response = self.put(file, request.get("content").and_then(Value::as_str).unwrap_or(""));
                if file == "savedPreferences.json" && response.get("ok") == Some(&Value::Bool(true)) {
                    self.firewall_changed();
                }
                response
            }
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
        let stored = |name: &str| self.read_trusted(name).and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok());
        if file == "savedPreferences.json" {
            if let Some(reason) = stored(file).as_ref().and_then(|old| rejects_weakening(old, &new)) {
                return json!({ "ok": false, "error": reason });
            }
        }
        if file == "blockData.json" {
            let delay = delay_of(stored("savedPreferences.json").as_ref());
            if let Some(reason) = stored(file).as_ref().and_then(|old| rejects_unblocking(old, &new, delay)) {
                return json!({ "ok": false, "error": reason });
            }
        }
        if !tracks(file) {
            return json!({ "ok": false, "error": "unknown file" });
        }
        match self.store.write(file, content) {
            Ok(()) => json!({ "ok": true }),
            Err(e) => json!({ "ok": false, "error": format!("could not save: {e}") }),
        }
    }

    pub fn serve(self: &Arc<Self>, stop: &Arc<AtomicBool>) -> Result<(), String> {
        let mut first = true;
        while !stop.load(Ordering::SeqCst) {
            let pipe = create_pipe_instance(&self.pipe, first)?;
            first = false;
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
        let user_sid = crate::guardian_windows::client_user_sid(pipe);
        let mut file = unsafe { fs::File::from_raw_handle(pipe.0 as RawHandle) };
        let mut line = String::new();
        let read = BufReader::new((&mut file).take(MAX_REQUEST_BYTES)).read_line(&mut line);
        let response = match read.ok().and_then(|_| serde_json::from_str::<Value>(line.trim()).ok()) {
            Some(request) => self.handle_client(&request, client_exe.as_deref(), user_sid.as_deref(), client_session(pipe)),
            None => json!({ "ok": false, "error": "unreadable request" }),
        };
        let _ = writeln!(file, "{response}");
        let _ = file.sync_all();
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }
}

fn pipe_open_mode(first: bool) -> FILE_FLAGS_AND_ATTRIBUTES {
    if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    }
}

fn create_pipe_instance(name: &str, first: bool) -> Result<HANDLE, String> {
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
            pipe_open_mode(first),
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

fn client_session(pipe: HANDLE) -> Option<u32> {
    let (mut pid, mut session) = (0u32, 0u32);
    unsafe {
        GetNamedPipeClientProcessId(pipe, &mut pid).ok()?;
        ProcessIdToSessionId(pid, &mut session).ok()?;
    }
    Some(session)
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

pub fn server_trusted(pipe_server_pid: Option<u32>, service_pid: Option<u32>) -> bool {
    match (pipe_server_pid, service_pid) {
        (Some(server), Some(service)) => server != 0 && server == service,
        _ => false,
    }
}

fn pipe_server_pid(file: &fs::File) -> Option<u32> {
    let mut pid = 0u32;
    unsafe { GetNamedPipeServerProcessId(HANDLE(file.as_raw_handle()), &mut pid) }.ok()?;
    Some(pid)
}

fn service_pid() -> Option<u32> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let service = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).ok()?;
    service.query_status().ok()?.process_id
}

pub fn request_at(pipe: &str, request: &Value) -> Result<Value, ServiceError> {
    let mut last = String::from("no attempt made");
    for _ in 0..6 {
        match fs::OpenOptions::new().read(true).write(true).open(pipe) {
            Ok(mut file) => {
                if pipe == PIPE_NAME && !server_trusted(pipe_server_pid(&file), service_pid()) {
                    return Err(ServiceError::Unreachable("the pipe is not served by the Eagle Blocker service".to_string()));
                }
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
    get_via(&|request| request_at(pipe, request), file)
}

pub fn put_to(pipe: &str, file: &str, content: &str) -> Result<(), ServiceError> {
    put_via(&|request| request_at(pipe, request), file, content)
}

fn get_via(send: &dyn Fn(&Value) -> Result<Value, ServiceError>, file: &str) -> Result<Option<String>, ServiceError> {
    let reply = send(&json!({ "op": "get", "file": file }))?;
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(ServiceError::Rejected(reply.get("error").and_then(Value::as_str).unwrap_or("refused").to_string()));
    }
    Ok(reply.get("content").and_then(Value::as_str).map(str::to_string))
}

fn put_via(send: &dyn Fn(&Value) -> Result<Value, ServiceError>, file: &str, content: &str) -> Result<(), ServiceError> {
    let reply = send(&json!({ "op": "put", "file": file, "content": content }))?;
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    Err(ServiceError::Rejected(reply.get("error").and_then(Value::as_str).unwrap_or("refused").to_string()))
}

fn disable_via(send: &dyn Fn(&Value) -> Result<Value, ServiceError>) -> Result<usize, ServiceError> {
    let reply = send(&json!({ "op": "disable_vpn_adapters" }))?;
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(reply.get("disabled").and_then(Value::as_u64).unwrap_or(0) as usize);
    }
    Err(ServiceError::Rejected(reply.get("error").and_then(Value::as_str).unwrap_or("refused").to_string()))
}

pub fn disable_vpn_adapters() -> Result<usize, ServiceError> {
    disable_via(&|request| request_at(PIPE_NAME, request))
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

const OPEN_SECURITY: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRPLORC;;;IU)";
const LOCKED_SECURITY: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;LCRPLORC;;;IU)";
const LOCK_REAPPLY_EVERY: Duration = Duration::from_secs(60);
const LOCK_CHECK_MS: u64 = 1000;

pub fn security_command(locked: bool) -> (String, Vec<String>) {
    let security = if locked { LOCKED_SECURITY } else { OPEN_SECURITY };
    ("sc.exe".to_string(), vec!["sdset".to_string(), SERVICE_NAME.to_string(), security.to_string()])
}

pub fn lock_wanted(preferences_text: Option<&str>) -> Option<bool> {
    let Some(text) = preferences_text else {
        return Some(false);
    };
    let preferences: Map<String, Value> = serde_json::from_str(text).ok()?;
    let on = |key: &str| preferences.get(key).and_then(Value::as_bool).unwrap_or(false);
    Some(!crate::signed_out(&preferences) && (on(crate::SERVICE_KEY) || on(crate::WATCHDOG_KEY)))
}

pub fn lock_step(
    preferences_text: Option<&str>,
    applied: &mut Option<(bool, Instant)>,
    now: Instant,
    apply: &dyn Fn(bool) -> bool,
) {
    let Some(locked) = lock_wanted(preferences_text).or(applied.map(|(locked, _)| locked)) else {
        return;
    };
    let settled = applied.is_some_and(|(last, at)| {
        last == locked && (!locked || now.saturating_duration_since(at) < LOCK_REAPPLY_EVERY)
    });
    if !settled && apply(locked) {
        *applied = Some((locked, now));
    }
}

fn saved_preferences_text() -> Result<Option<String>, std::io::Error> {
    match fs::read_to_string(Path::new(TRUSTED_DIR).join(PREFERENCES_FILE)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn set_security(locked: bool) -> bool {
    let (program, args) = security_command(locked);
    Command::new(program).args(args).output().is_ok_and(|output| output.status.success())
}

fn keep_locked(stop: Arc<AtomicBool>) {
    let mut applied = None;
    while !stop.load(Ordering::SeqCst) {
        if let Ok(text) = saved_preferences_text() {
            lock_step(text.as_deref(), &mut applied, Instant::now(), &set_security);
        }
        thread::sleep(Duration::from_millis(LOCK_CHECK_MS));
    }
}

pub fn start_command() -> (String, Vec<String>) {
    ("sc.exe".to_string(), vec!["start".to_string(), SERVICE_NAME.to_string()])
}

const RESTART_ATTEMPTS: usize = 10;
const RESTART_DELAY: Duration = Duration::from_secs(15);

fn restart_actions() -> Vec<ServiceAction> {
    (0..RESTART_ATTEMPTS)
        .map(|_| ServiceAction { action_type: ServiceActionType::Restart, delay: RESTART_DELAY })
        .collect()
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
    let service = match manager.open_service(SERVICE_NAME, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG) {
        Ok(existing) => {
            existing.change_config(&info).map_err(|e| format!("could not update the service: {e}"))?;
            existing
        }
        Err(_) => manager
            .create_service(&info, ServiceAccess::START | ServiceAccess::CHANGE_CONFIG)
            .map_err(|e| format!("could not create the service: {e}"))?,
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(restart_actions()),
        })
        .map_err(|e| format!("could not set the restart actions: {e}"))?;
    service.set_failure_actions_on_non_crash_failures(true).map_err(|e| format!("could not set failure handling: {e}"))?;
    let locked = saved_preferences_text().ok().and_then(|text| lock_wanted(text.as_deref())).unwrap_or(false);
    let (program, args) = security_command(locked);
    let output = Command::new(program).args(args).output().map_err(|e| format!("could not set who may start the service: {e}"))?;
    if !output.status.success() {
        return Err(format!("could not set who may start the service: {}", String::from_utf8_lossy(&output.stdout)));
    }
    match service.start::<&str>(&[]) {
        Ok(()) => {}
        Err(windows_service::Error::Winapi(e)) if already_running(e.raw_os_error()) => {}
        Err(e) => return Err(format!("could not start the service: {e}")),
    }
    safe_mode::register(&safe_mode::RealSafeBoot)
}

pub fn update_service(exe: &Path) -> Result<(), String> {
    if !installed() {
        return Ok(());
    }
    install_service(exe)
}

fn already_running(code: Option<i32>) -> bool {
    code == Some(1056)
}

pub fn remove_service() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("could not open the service manager: {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("could not open the service: {e}"))?;
    let _ = service.stop();
    thread::sleep(Duration::from_secs(2));
    let _ = Syncer::real().remove();
    service.delete().map_err(|e| format!("could not delete the service: {e}"))?;
    safe_mode::unregister(&safe_mode::RealSafeBoot)
}

pub fn remove_trusted_data() {
    let _ = fs::remove_dir_all(TRUSTED_DIR);
}

const RELAUNCH_CHECK_MS: u64 = 500;
const RELAUNCH_EVERY: Duration = Duration::from_secs(5);
const RELAUNCH_COOLDOWN: Duration = Duration::from_secs(20);

pub trait Machine {
    fn user_session(&self) -> Option<u32>;
    fn app_running(&self, exe: &Path, session: u32) -> bool;
    fn launch(&self, exe: &Path, session: u32) -> Result<(), String>;
}

pub fn relaunch_session(app_running: bool, user_session: Option<u32>, since_last_launch: Option<Duration>) -> Option<u32> {
    if app_running {
        return None;
    }
    let session = user_session?;
    if since_last_launch.is_some_and(|elapsed| elapsed < RELAUNCH_COOLDOWN) {
        return None;
    }
    Some(session)
}

pub fn relaunch_step(machine: &dyn Machine, exe: &Path, last_launch: &mut Option<Instant>, now: Instant) -> Option<Result<(), String>> {
    let session = machine.user_session();
    let running = session.is_some_and(|session| machine.app_running(exe, session));
    let since = last_launch.map(|launched| now.saturating_duration_since(launched));
    let session = relaunch_session(running, session, since)?;
    *last_launch = Some(now);
    Some(machine.launch(exe, session))
}

const PREFERENCES_FILE: &str = "savedPreferences.json";
const WATCHDOG_SWITCH: &str = crate::WATCHDOG_KEY;

pub fn relaunch_wanted(preferences_text: Option<&str>) -> bool {
    preferences_text
        .and_then(|text| serde_json::from_str::<Map<String, Value>>(text).ok())
        .is_some_and(|preferences| {
            !crate::signed_out(&preferences) && preferences.get(WATCHDOG_SWITCH).and_then(Value::as_bool).unwrap_or(false)
        })
}

pub fn relaunch_if_wanted(
    machine: &dyn Machine,
    exe: &Path,
    last_launch: &mut Option<Instant>,
    now: Instant,
    preferences_text: Option<&str>,
) -> Option<Result<(), String>> {
    if !relaunch_wanted(preferences_text) {
        return None;
    }
    relaunch_step(machine, exe, last_launch, now)
}

struct RealMachine;

impl Machine for RealMachine {
    fn user_session(&self) -> Option<u32> {
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session == u32::MAX {
            return None;
        }
        let mut token = HANDLE::default();
        unsafe { WTSQueryUserToken(session, &mut token) }.ok()?;
        unsafe {
            let _ = CloseHandle(token);
        }
        Some(session)
    }

    fn app_running(&self, exe: &Path, session: u32) -> bool {
        let wanted = exe.to_string_lossy().to_lowercase();
        let file_name = exe.file_name().map(|name| name.to_string_lossy().to_lowercase()).unwrap_or_default();
        let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else { return false };
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = false;
        let mut more = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        while more && !found {
            let name = String::from_utf16_lossy(&entry.szExeFile).trim_end_matches('\0').to_lowercase();
            if name == file_name {
                let mut process_session = 0u32;
                let in_session = unsafe { ProcessIdToSessionId(entry.th32ProcessID, &mut process_session) }.is_ok() && process_session == session;
                found = in_session && process_image_path(entry.th32ProcessID).is_some_and(|path| path.to_lowercase() == wanted);
            }
            more = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
        }
        unsafe {
            let _ = CloseHandle(snapshot);
        }
        found
    }

    fn launch(&self, exe: &Path, session: u32) -> Result<(), String> {
        let mut token = HANDLE::default();
        unsafe { WTSQueryUserToken(session, &mut token) }.map_err(|e| format!("could not get the user token: {e}"))?;
        let mut environment = std::ptr::null_mut();
        let have_environment = unsafe { CreateEnvironmentBlock(&mut environment, token, BOOL(0)) }.is_ok();
        let mut command_line: Vec<u16> = format!("\"{}\"", exe.to_string_lossy()).encode_utf16().chain(std::iter::once(0)).collect();
        let mut desktop: Vec<u16> = "winsta0\\default".encode_utf16().chain(std::iter::once(0)).collect();
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop.as_mut_ptr()),
            ..Default::default()
        };
        let mut process = PROCESS_INFORMATION::default();
        let working_dir = HSTRING::from(exe.parent().map(|dir| dir.to_string_lossy().to_string()).unwrap_or_default());
        let created = unsafe {
            CreateProcessAsUserW(
                token,
                None,
                PWSTR(command_line.as_mut_ptr()),
                None,
                None,
                BOOL(0),
                CREATE_UNICODE_ENVIRONMENT,
                have_environment.then_some(environment as *const _),
                &working_dir,
                &startup,
                &mut process,
            )
        };
        unsafe {
            if have_environment {
                let _ = DestroyEnvironmentBlock(environment);
            }
            if created.is_ok() {
                let _ = CloseHandle(process.hProcess);
                let _ = CloseHandle(process.hThread);
            }
            let _ = CloseHandle(token);
        }
        created.map_err(|e| format!("could not start the app: {e}"))
    }
}

fn process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let queried = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length);
        let _ = CloseHandle(process);
        queried.ok()?;
        Some(String::from_utf16_lossy(&buffer[..length as usize]))
    }
}

fn watch_app(exe: PathBuf, stop: Arc<AtomicBool>) {
    let machine = RealMachine;
    let mut last_launch = None;
    let mut next_check = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= next_check {
            let preferences = fs::read_to_string(Path::new(TRUSTED_DIR).join(PREFERENCES_FILE)).ok();
            if let Some(Err(e)) = relaunch_if_wanted(&machine, &exe, &mut last_launch, now, preferences.as_deref()) {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("relaunch-error.txt"), e);
            }
            let protection = fs::read_to_string(Path::new(TRUSTED_DIR).join(guardian::STATE_FILE)).ok();
            if let Err(e) = uninstall_listing::sync(&uninstall_listing::InstalledApps, protection.as_deref()) {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("listing-error.txt"), e);
            }
            next_check = now + RELAUNCH_EVERY;
        }
        thread::sleep(Duration::from_millis(RELAUNCH_CHECK_MS));
    }
}

fn keep_safe_mode_entries(stop: Arc<AtomicBool>) {
    let mut next_check = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        if Instant::now() >= next_check {
            if let Err(e) = safe_mode::restore(&safe_mode::RealSafeBoot) {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("safe-boot-error.txt"), e);
            }
            next_check = Instant::now() + safe_mode::CHECK_EVERY;
        }
        thread::sleep(Duration::from_millis(RELAUNCH_CHECK_MS));
    }
}

define_windows_service!(ffi_service_main, service_main);

const FIREWALL_EVERY: Duration = Duration::from_secs(60);
const FIREWALL_STEP: Duration = Duration::from_millis(500);

fn watch_firewall(server: &Server, stop: &AtomicBool, signals: &mpsc::Receiver<()>) {
    let mut waited = FIREWALL_EVERY;
    while !stop.load(Ordering::SeqCst) {
        let signalled = signals.recv_timeout(FIREWALL_STEP).is_ok();
        while signals.try_recv().is_ok() {}
        if signalled || waited >= FIREWALL_EVERY {
            waited = Duration::ZERO;
            if let Err(reason) = server.sync_firewall() {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("firewall-error.txt"), reason);
            }
        } else {
            waited += FIREWALL_STEP;
        }
    }
}

pub fn run_as_service() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run() {
        let _ = fs::write(Path::new(TRUSTED_DIR).join("service-error.txt"), e);
    }
}

fn accepted_controls() -> ServiceControlAccept {
    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
}

fn handle_control(control: ServiceControl, write_entries: &dyn Fn(), request_stop: &dyn Fn()) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop => request_stop(),
        ServiceControl::Shutdown => {
            write_entries();
            request_stop();
        }
        ServiceControl::Interrogate => {}
        _ => return ServiceControlHandlerResult::NotImplemented,
    }
    ServiceControlHandlerResult::NoError
}

fn run() -> Result<(), String> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let failure_tx = stop_tx.clone();
    let handler = move |control| {
        let write_entries = || {
            if let Err(e) = safe_mode::restore(&safe_mode::RealSafeBoot) {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("safe-boot-error.txt"), e);
            }
        };
        let request_stop = || {
            let _ = stop_tx.send(());
        };
        handle_control(control, &write_entries, &request_stop)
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
    status_handle.set_service_status(status(ServiceState::Running, accepted_controls())).map_err(|e| e.to_string())?;

    let dir = PathBuf::from(TRUSTED_DIR);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = Command::new("icacls")
        .arg(&dir)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        .output();

    let exe_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    let server = Arc::new(Server::new(PIPE_NAME, &dir, exe_dir));
    let stop = Arc::new(AtomicBool::new(false));
    let pipe_failed = Arc::new(AtomicBool::new(false));
    let worker = {
        let (server, stop, pipe_failed) = (Arc::clone(&server), Arc::clone(&stop), Arc::clone(&pipe_failed));
        thread::spawn(move || {
            if let Err(e) = server.serve(&stop) {
                let _ = fs::write(Path::new(TRUSTED_DIR).join("service-error.txt"), e);
                pipe_failed.store(true, Ordering::SeqCst);
                let _ = failure_tx.send(());
            }
        })
    };

    let duties = safe_mode::duties(safe_mode::active());
    let watcher = std::env::current_exe().ok().filter(|_| duties.watch_app).map(|exe| {
        let stop = Arc::clone(&stop);
        thread::spawn(move || watch_app(exe, stop))
    });

    let signals = server.run_firewall_in_background();
    let (firewall, _unheard) = if duties.firewall {
        let (server, stop) = (Arc::clone(&server), Arc::clone(&stop));
        (Some(thread::spawn(move || watch_firewall(&server, &stop, &signals))), None)
    } else {
        (None, Some(signals))
    };

    let safe_boot = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || keep_safe_mode_entries(stop))
    };

    let lock = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || keep_locked(stop))
    };

    let _ = stop_rx.recv();
    stop_server(PIPE_NAME, &stop);
    let _ = lock.join();
    let _ = safe_boot.join();
    let _ = worker.join();
    if let Some(firewall) = firewall {
        let _ = firewall.join();
    }
    if let Some(watcher) = watcher {
        let _ = watcher.join();
    }
    let mut stopped = status(ServiceState::Stopped, ServiceControlAccept::empty());
    if pipe_failed.load(Ordering::SeqCst) {
        stopped.exit_code = ServiceExitCode::ServiceSpecific(1);
    }
    status_handle.set_service_status(stopped).map_err(|e| e.to_string())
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

    struct FakeMachine {
        session: Option<u32>,
        running: bool,
        launch_fails: bool,
        launches: std::cell::RefCell<Vec<u32>>,
    }

    impl FakeMachine {
        fn new(session: Option<u32>, running: bool) -> Self {
            FakeMachine { session, running, launch_fails: false, launches: std::cell::RefCell::new(Vec::new()) }
        }
    }

    impl Machine for FakeMachine {
        fn user_session(&self) -> Option<u32> {
            self.session
        }

        fn app_running(&self, _exe: &Path, _session: u32) -> bool {
            self.running
        }

        fn launch(&self, _exe: &Path, session: u32) -> Result<(), String> {
            self.launches.borrow_mut().push(session);
            if self.launch_fails { Err("no".to_string()) } else { Ok(()) }
        }
    }

    #[test]
    fn the_app_is_relaunched_only_when_missing_and_a_user_is_logged_on() {
        let exe = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let now = Instant::now();

        let missing = FakeMachine::new(Some(1), false);
        let mut last = None;
        assert_eq!(relaunch_step(&missing, exe, &mut last, now), Some(Ok(())));
        assert_eq!(*missing.launches.borrow(), vec![1]);

        let running = FakeMachine::new(Some(1), true);
        assert_eq!(relaunch_step(&running, exe, &mut None, now), None);
        assert!(running.launches.borrow().is_empty());

        let nobody = FakeMachine::new(None, false);
        assert_eq!(relaunch_step(&nobody, exe, &mut None, now), None);
        assert!(nobody.launches.borrow().is_empty());
    }

    #[test]
    fn the_app_is_only_relaunched_when_the_watchdog_switch_is_on() {
        assert!(relaunch_wanted(Some(r#"{"watchdogService":true}"#)));
        assert!(!relaunch_wanted(Some(r#"{"watchdogService":false}"#)));
        assert!(!relaunch_wanted(Some(r#"{"blockSettingsSwitch":true}"#)));
        assert!(!relaunch_wanted(Some(r#"{"watchdogService":"true"}"#)));
        assert!(!relaunch_wanted(Some("not json")));
        assert!(!relaunch_wanted(Some("")));
        assert!(!relaunch_wanted(None));
    }

    #[test]
    fn a_missing_app_is_not_relaunched_while_the_watchdog_is_off() {
        let exe = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let now = Instant::now();

        let off = FakeMachine::new(Some(1), false);
        let mut last = None;
        assert_eq!(relaunch_if_wanted(&off, exe, &mut last, now, Some(r#"{"watchdogService":false}"#)), None);
        assert!(off.launches.borrow().is_empty());
        assert_eq!(last, None);

        let unreadable = FakeMachine::new(Some(1), false);
        assert_eq!(relaunch_if_wanted(&unreadable, exe, &mut None, now, None), None);
        assert!(unreadable.launches.borrow().is_empty());

        let on = FakeMachine::new(Some(1), false);
        let mut last = None;
        assert_eq!(relaunch_if_wanted(&on, exe, &mut last, now, Some(r#"{"watchdogService":true}"#)), Some(Ok(())));
        assert_eq!(*on.launches.borrow(), vec![1]);
    }

    #[test]
    fn normal_users_may_start_the_service_but_only_admins_may_change_or_delete_it() {
        for locked in [false, true] {
            let (program, args) = security_command(locked);
            assert_eq!(program, "sc.exe");
            assert_eq!(&args[..2], ["sdset", SERVICE_NAME]);
            let sddl = &args[2];
            assert!(sddl.contains("(A;;LCRPLORC;;;IU)"));
            assert!(sddl.contains(";;;BA)"));
            assert!(!sddl.contains("WD)"));
            assert!(!sddl.contains(";;;AU)"));
        }
        assert_eq!(start_command(), ("sc.exe".to_string(), vec!["start".to_string(), SERVICE_NAME.to_string()]));
    }

    fn rights(sddl: &str, account: &str) -> Vec<String> {
        let entry = sddl.split('(').find(|entry| entry.ends_with(&format!(";;;{account})"))).unwrap();
        let codes: Vec<char> = entry.split(';').nth(2).unwrap().chars().collect();
        codes.chunks(2).map(|code| code.iter().collect()).collect()
    }

    #[test]
    fn a_locked_service_lets_admins_look_and_start_but_not_stop_delete_or_change_it() {
        let locked = &security_command(true).1[2];
        let admins = rights(locked, "BA");
        for denied in ["DC", "WP", "DT", "SD", "WD", "WO"] {
            assert!(!admins.contains(&denied.to_string()), "{denied}");
        }
        for allowed in ["CC", "LC", "RP"] {
            assert!(admins.contains(&allowed.to_string()), "{allowed}");
        }
        for text in [locked, &security_command(false).1[2]] {
            let system = rights(text, "SY");
            for needed in ["DC", "WP", "SD", "WD"] {
                assert!(system.contains(&needed.to_string()), "{needed}");
            }
        }
        let open = rights(&security_command(false).1[2], "BA");
        assert!(open.contains(&"WP".to_string()) && open.contains(&"SD".to_string()));
    }

    #[test]
    fn the_service_is_locked_only_while_protection_is_on() {
        assert_eq!(lock_wanted(None), Some(false));
        assert_eq!(lock_wanted(Some("not json")), None);
        assert_eq!(lock_wanted(Some("{}")), Some(false));
        assert_eq!(lock_wanted(Some(r#"{"protectiveService":true}"#)), Some(true));
        assert_eq!(lock_wanted(Some(r#"{"watchdogService":true}"#)), Some(true));
    }

    #[test]
    fn the_lock_is_applied_on_change_and_put_back_while_on() {
        let calls = std::cell::RefCell::new(Vec::new());
        let apply = |locked: bool| {
            calls.borrow_mut().push(locked);
            true
        };
        let start = Instant::now();
        let mut applied = None;
        let on = Some(r#"{"protectiveService":true}"#);
        lock_step(Some("{}"), &mut applied, start, &apply);
        lock_step(Some("{}"), &mut applied, start + LOCK_REAPPLY_EVERY, &apply);
        lock_step(on, &mut applied, start + LOCK_REAPPLY_EVERY, &apply);
        lock_step(on, &mut applied, start + LOCK_REAPPLY_EVERY, &apply);
        lock_step(Some("broken"), &mut applied, start + LOCK_REAPPLY_EVERY * 2, &apply);
        lock_step(Some("{}"), &mut applied, start + LOCK_REAPPLY_EVERY * 2, &apply);
        assert_eq!(*calls.borrow(), vec![false, true, true, false]);

        let mut failed = None;
        lock_step(on, &mut failed, start, &|_| false);
        assert!(failed.is_none());
    }

    #[test]
    fn a_shutdown_writes_the_safe_mode_entries_before_stopping() {
        let log = std::cell::RefCell::new(Vec::new());
        let write = || log.borrow_mut().push("write");
        let stop = || log.borrow_mut().push("stop");
        let send = |control| matches!(handle_control(control, &write, &stop), ServiceControlHandlerResult::NoError);

        assert!(accepted_controls().contains(ServiceControlAccept::SHUTDOWN));
        assert!(accepted_controls().contains(ServiceControlAccept::STOP));
        assert!(send(ServiceControl::Shutdown));
        assert_eq!(*log.borrow(), vec!["write", "stop"]);

        log.borrow_mut().clear();
        assert!(send(ServiceControl::Stop));
        assert_eq!(*log.borrow(), vec!["stop"]);

        log.borrow_mut().clear();
        assert!(send(ServiceControl::Interrogate));
        assert!(!send(ServiceControl::Pause));
        assert!(log.borrow().is_empty());
    }

    #[test]
    fn a_failed_service_is_restarted_ten_times_fifteen_seconds_apart() {
        let actions = restart_actions();
        assert_eq!(actions.len(), 10);
        assert!(actions.iter().all(|action| action.delay == Duration::from_secs(15)));
        assert!(actions.iter().all(|action| action.action_type == ServiceActionType::Restart));
    }

    #[test]
    fn only_the_first_pipe_instance_is_flagged_as_first() {
        assert_eq!(pipe_open_mode(true), PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE);
        assert_eq!(pipe_open_mode(false), PIPE_ACCESS_DUPLEX);
    }

    #[test]
    fn the_app_only_trusts_a_pipe_served_by_the_service_process() {
        assert!(server_trusted(Some(4242), Some(4242)));
        assert!(!server_trusted(Some(4242), Some(1717)));
        assert!(!server_trusted(None, Some(4242)));
        assert!(!server_trusted(Some(4242), None));
        assert!(!server_trusted(None, None));
        assert!(!server_trusted(Some(0), Some(0)));
    }

    #[test]
    fn the_relaunch_waits_between_attempts() {
        let exe = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let start = Instant::now();
        let machine = FakeMachine::new(Some(2), false);
        let mut last = None;
        assert!(relaunch_step(&machine, exe, &mut last, start).is_some());
        assert!(relaunch_step(&machine, exe, &mut last, start + Duration::from_secs(5)).is_none());
        assert!(relaunch_step(&machine, exe, &mut last, start + RELAUNCH_COOLDOWN).is_some());
        assert_eq!(*machine.launches.borrow(), vec![2, 2]);
    }

    #[test]
    fn a_failed_launch_is_reported_and_still_waits() {
        let exe = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let start = Instant::now();
        let mut machine = FakeMachine::new(Some(1), false);
        machine.launch_fails = true;
        let mut last = None;
        assert_eq!(relaunch_step(&machine, exe, &mut last, start), Some(Err("no".to_string())));
        assert!(relaunch_step(&machine, exe, &mut last, start + Duration::from_secs(1)).is_none());
    }

    #[derive(Clone, Default)]
    struct MemoryStore(Arc<Mutex<std::collections::HashMap<String, String>>>);

    impl TrustedStore for MemoryStore {
        fn read(&self, name: &str) -> Option<String> {
            self.0.lock().unwrap().get(name).cloned()
        }

        fn write(&self, name: &str, content: &str) -> std::io::Result<()> {
            self.0.lock().unwrap().insert(name.to_string(), content.to_string());
            Ok(())
        }
    }

    fn memory_server(allowed_dir: Option<PathBuf>) -> (Server, MemoryStore) {
        let store = MemoryStore::default();
        (Server::with_store(r"\\.\pipe\unused", Box::new(store.clone()), allowed_dir), store)
    }

    struct RanCommands(Arc<Mutex<Vec<String>>>);

    impl crate::admin::Pc for RanCommands {
        fn interface(&self) -> Result<String, String> {
            Ok("Wi-Fi".to_string())
        }
        fn dns_shown(&self, _: &str) -> Result<String, String> {
            Ok(String::new())
        }
        fn hosts(&self) -> Option<String> {
            None
        }
        fn stage_hosts(&self, _: &str) -> Option<PathBuf> {
            None
        }
        fn extension_settings(&self, _: &str) -> Option<String> {
            None
        }
        fn exe(&self) -> Result<String, String> {
            Ok(r"C:\Program Files\EagleBlocker\eagleblocker.exe".to_string())
        }
        fn startup_leftovers(&self) -> (bool, bool) {
            (true, true)
        }
        fn run(&self, command: &str) -> Result<(), String> {
            self.0.lock().unwrap().push(command.to_string());
            Ok(())
        }
    }

    #[test]
    fn admin_tasks_need_the_app_and_obey_the_saved_locks() {
        let ran = Arc::new(Mutex::new(Vec::new()));
        let (server, _) = memory_server(Some(PathBuf::from(r"C:\Program Files\EagleBlocker")));
        let server = server.with_pc(Box::new(RanCommands(Arc::clone(&ran))));
        let app = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        let request = json!({ "op": "admin", "task": { "name": "dns_off" } });

        let stranger = server.handle(&request, Some(Path::new(r"C:\other.exe")));
        assert_eq!(stranger["error"], "caller is not the Eagle Blocker app");
        assert_eq!(server.handle(&request, Some(app))["error"], "that protection is locked");
        let made_up = json!({ "op": "admin", "task": { "name": "run", "command": "calc" } });
        assert_eq!(server.handle(&made_up, Some(app))["error"], "unknown task");
        assert!(ran.lock().unwrap().is_empty());

        let unlock = json!({ "op": "put", "file": "savedPreferences.json", "content": r#"{"dnsUnlocked":true}"# });
        assert_eq!(server.handle(&unlock, Some(app))["ok"], true);
        assert_eq!(server.handle(&request, Some(app))["ok"], true);
        assert_eq!(ran.lock().unwrap().len(), 1);
    }

    #[test]
    fn only_the_app_may_ask_who_else_is_signed_in_on_this_pc() {
        let (server, _) = memory_server(Some(PathBuf::from(r"C:\Program Files\EagleBlocker")));
        let own = pc_account::users_folder().join(r"amy\AppData\Roaming\app\account.json");
        let request = json!({ "op": pc_account::OP, "path": own.to_string_lossy() });

        let stranger = server.handle(&request, Some(Path::new(r"C:\other.exe")));
        assert_eq!(stranger["error"], "caller is not the Eagle Blocker app");

        let app = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        assert_eq!(server.handle(&request, Some(app)), json!({ "ok": true, "taken": false }));
    }

    #[test]
    fn guardian_requests_need_the_app_a_known_user_and_never_save_a_file() {
        let (server, store) = memory_server(Some(PathBuf::from(r"C:\Program Files\EagleBlocker")));
        let request = json!({ "op": "guardian_setup", "token": "t" });

        let stranger = server.handle_from(&request, Some(Path::new(r"C:\other.exe")), Some("S-1"));
        assert_eq!(stranger["error"], "caller is not the Eagle Blocker app");

        let app = Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe");
        assert_eq!(server.handle(&request, Some(app))["ok"], false);
        let forged = json!({ "op": "put", "file": guardian::STATE_FILE, "content": "{}" });
        assert_eq!(server.handle(&forged, Some(app))["error"], "unknown file");
        assert!(store.0.lock().unwrap().is_empty());
    }

    struct LockablePc(std::sync::atomic::AtomicBool);

    impl guardian::Accounts for LockablePc {
        fn is_admin(&self, _: &str) -> Result<bool, String> {
            Ok(self.0.load(Ordering::SeqCst))
        }

        fn other_admins(&self, _: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }

        fn exists(&self) -> Result<bool, String> {
            Ok(false)
        }

        fn create(&self, _: &str) -> Result<(), String> {
            Ok(())
        }

        fn set_password(&self, _: &str) -> Result<(), String> {
            Ok(())
        }

        fn works_as_admin(&self, _: &str) -> bool {
            true
        }

        fn delete(&self) -> Result<(), String> {
            Ok(())
        }

        fn add_admin(&self, _: &str) -> Result<(), String> {
            Ok(())
        }

        fn remove_admin(&self, _: &str) -> Result<(), String> {
            self.0.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    struct AgreeingCloud;

    impl guardian::Server for AgreeingCloud {
        fn call(&self, _: Value) -> Result<Value, String> {
            Ok(json!({ "id": "1", "uid": "me", "locked": true }))
        }
    }

    #[test]
    fn only_a_successful_lock_signs_the_asking_session_out() {
        let (server, _) = memory_server(None);
        let signed_out = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&signed_out);
        let server = server
            .with_guardian(Box::new(LockablePc(true.into())), Box::new(|_| Box::new(AgreeingCloud)))
            .with_sign_out(Box::new(move |session, wait| record.lock().unwrap().push((session, wait.as_secs()))));
        let ask = |op: &str, session| server.handle_client(&json!({ "op": op, "token": "t" }), None, Some("S-1"), session);

        assert!(ask("guardian_status", Some(2)).get("signOutInMs").is_none());
        let locked = ask("guardian_setup", Some(2));
        assert_eq!((&locked["ok"], &locked["signOutInMs"]), (&json!(true), &json!(60000)));
        assert_eq!(ask("guardian_setup", Some(2))["ok"], json!(false));

        assert_eq!(*signed_out.lock().unwrap(), [(2, 60)]);
    }

    struct FakeAdapters {
        active: Vec<Adapter>,
        failing: Vec<String>,
        disabled: Arc<Mutex<Vec<String>>>,
    }

    impl AdapterControl for FakeAdapters {
        fn active(&self) -> Vec<Adapter> {
            self.active.clone()
        }

        fn disable(&self, name: &str) -> Result<(), String> {
            if self.failing.iter().any(|failing| failing == name) {
                return Err("no".to_string());
            }
            self.disabled.lock().unwrap().push(name.to_string());
            Ok(())
        }
    }

    fn adapter_server(names: &[&str], failing: &[&str], allowed_dir: Option<PathBuf>) -> (Server, Arc<Mutex<Vec<String>>>) {
        let disabled = Arc::new(Mutex::new(Vec::new()));
        let control = FakeAdapters {
            active: names.iter().map(|name| Adapter { name: name.to_string(), description: "VPN".to_string(), up: true }).collect(),
            failing: failing.iter().map(|name| name.to_string()).collect(),
            disabled: disabled.clone(),
        };
        let (server, _) = memory_server(allowed_dir);
        (server.with_adapter_control(Box::new(control)), disabled)
    }

    struct RecordingMachine {
        scripts: Arc<Mutex<Vec<String>>>,
        dns: Vec<std::net::IpAddr>,
    }

    impl crate::firewall_sync::Machine for RecordingMachine {
        fn run_script(&self, script: &str) -> Result<(), String> {
            self.scripts.lock().unwrap().push(script.to_string());
            Ok(())
        }

        fn dns_servers(&self) -> Vec<std::net::IpAddr> {
            self.dns.clone()
        }
    }

    fn firewall_server() -> (Server, Arc<Mutex<Vec<String>>>) {
        let scripts = Arc::new(Mutex::new(Vec::new()));
        let machine = RecordingMachine {
            scripts: scripts.clone(),
            dns: ["127.0.0.1", "185.228.168.168"].iter().map(|text| text.parse().unwrap()).collect(),
        };
        let (server, _) = memory_server(None);
        (server.with_firewall_machine(Box::new(machine)), scripts)
    }

    fn put_preferences(server: &Server, content: Value) -> Value {
        server.handle(&json!({ "op": "put", "file": "savedPreferences.json", "content": content.to_string() }), None)
    }

    #[test]
    fn saving_the_preferences_puts_the_firewall_rules_in_line_with_them() {
        let (server, scripts) = firewall_server();
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, crate::DNS_STRICT: true }))["ok"], true);
        assert_eq!(scripts.lock().unwrap().len(), 1);
        assert!(scripts.lock().unwrap()[0].contains("New-NetFirewallRule"));
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, crate::DNS_STRICT: true }))["ok"], true);
        assert_eq!(scripts.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_rules_stay_while_the_delay_has_not_unlocked_the_switch() {
        let (server, scripts) = firewall_server();
        put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, "dnsUnlocked": false }));
        let refused = put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: false, "dnsUnlocked": false }));
        assert_eq!(refused["ok"], false);
        assert_eq!(scripts.lock().unwrap().len(), 1);
        assert!(scripts.lock().unwrap()[0].contains("New-NetFirewallRule"));
    }

    #[test]
    fn the_rules_are_removed_once_the_switch_is_legitimately_turned_off() {
        let (server, scripts) = firewall_server();
        put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, "dnsUnlocked": false }));
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, "dnsUnlocked": true }))["ok"], true);
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: false, "dnsUnlocked": true }))["ok"], true);
        let all = scripts.lock().unwrap().clone();
        let last = all.last().unwrap();
        assert!(last.contains("Remove-NetFirewallRule"));
        assert!(!last.contains("New-NetFirewallRule"));
    }

    #[test]
    fn saving_the_block_list_does_not_touch_the_firewall() {
        let (server, scripts) = firewall_server();
        let reply = server.handle(&json!({ "op": "put", "file": "blockData.json", "content": "{}" }), None);
        assert_eq!(reply["ok"], true);
        assert!(scripts.lock().unwrap().is_empty());
    }

    #[test]
    fn with_the_background_worker_a_save_only_wakes_it_and_does_not_run_the_script_itself() {
        let (server, scripts) = firewall_server();
        let signals = server.run_firewall_in_background();
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true }))["ok"], true);
        assert!(scripts.lock().unwrap().is_empty());
        assert!(signals.try_recv().is_ok());
        assert_eq!(server.sync_firewall(), Ok(true));
        assert_eq!(scripts.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_refused_save_does_not_wake_the_background_worker() {
        let (server, _) = firewall_server();
        let signals = server.run_firewall_in_background();
        put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: true, "dnsUnlocked": false }));
        while signals.try_recv().is_ok() {}
        assert_eq!(put_preferences(&server, json!({ crate::PROTECTIVE_DNS_KEY: false, "dnsUnlocked": false }))["ok"], false);
        assert!(signals.try_recv().is_err());
    }

    #[test]
    fn the_periodic_check_applies_the_stored_settings_and_does_nothing_when_nothing_changed() {
        let (server, scripts) = firewall_server();
        put_preferences(&server, json!({ crate::CONTENT_KEY: true }));
        assert_eq!(server.sync_firewall(), Ok(false));
        let all = scripts.lock().unwrap().clone();
        assert_eq!(all.len(), 1);
        assert!(all[0].contains("tor"));
        assert!(all[0].contains("vpn"));
    }

    #[test]
    fn the_service_turns_off_the_active_vpn_adapters_it_found_itself() {
        let (server, disabled) = adapter_server(&["NordLynx", "Work VPN"], &[], None);
        let reply = server.handle(&json!({ "op": "disable_vpn_adapters" }), None);
        assert_eq!(reply, json!({ "ok": true, "disabled": 2 }));
        assert_eq!(*disabled.lock().unwrap(), vec!["NordLynx".to_string(), "Work VPN".to_string()]);
    }

    #[test]
    fn names_in_the_request_are_ignored() {
        let (server, disabled) = adapter_server(&["NordLynx"], &[], None);
        let reply = server.handle(&json!({ "op": "disable_vpn_adapters", "name": "Wi-Fi", "file": "x" }), None);
        assert_eq!(reply, json!({ "ok": true, "disabled": 1 }));
        assert_eq!(*disabled.lock().unwrap(), vec!["NordLynx".to_string()]);
    }

    #[test]
    fn with_no_active_vpn_adapter_nothing_is_turned_off() {
        let (server, disabled) = adapter_server(&[], &[], None);
        assert_eq!(server.handle(&json!({ "op": "disable_vpn_adapters" }), None), json!({ "ok": true, "disabled": 0 }));
        assert!(disabled.lock().unwrap().is_empty());
    }

    #[test]
    fn a_failure_is_reported_and_the_others_are_still_turned_off() {
        let (server, disabled) = adapter_server(&["One", "Two"], &["One"], None);
        let reply = server.handle(&json!({ "op": "disable_vpn_adapters" }), None);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["disabled"], 1);
        assert_eq!(*disabled.lock().unwrap(), vec!["Two".to_string()]);
    }

    #[test]
    fn only_the_app_may_ask_for_adapters_to_be_turned_off() {
        let allowed = PathBuf::from(r"C:\Program Files\EagleBlocker");
        let (server, disabled) = adapter_server(&["NordLynx"], &[], Some(allowed));
        let stranger = server.handle(&json!({ "op": "disable_vpn_adapters" }), Some(Path::new(r"C:\Temp\x.exe")));
        assert_eq!(stranger["ok"], false);
        let unknown = server.handle(&json!({ "op": "disable_vpn_adapters" }), None);
        assert_eq!(unknown["ok"], false);
        assert!(disabled.lock().unwrap().is_empty());
        let app = server.handle(&json!({ "op": "disable_vpn_adapters" }), Some(Path::new(r"C:\Program Files\EagleBlocker\eagleblocker.exe")));
        assert_eq!(app["ok"], true);
    }

    #[test]
    fn the_adapter_name_travels_in_the_environment_and_never_in_the_command() {
        let (program, args) = disable_adapter_command();
        assert_eq!(program, "powershell");
        let script = args.join(" ");
        assert!(script.contains(&format!("$env:{ADAPTER_VARIABLE}")));
        assert!(script.contains("-ceq"));
        assert!(!script.contains("*"));
    }

    #[test]
    fn the_app_reads_the_count_from_the_reply() {
        assert_eq!(disable_via(&|_| Ok(json!({ "ok": true, "disabled": 3 }))).unwrap(), 3);
        assert!(matches!(disable_via(&|_| Ok(json!({ "ok": false, "error": "refused" }))), Err(ServiceError::Rejected(_))));
        assert!(matches!(disable_via(&|_| Err(ServiceError::Unreachable("down".to_string()))), Err(ServiceError::Unreachable(_))));
    }

    fn switches(pairs: &[(&str, bool)]) -> Map<String, Value> {
        pairs.iter().map(|(key, value)| (key.to_string(), Value::Bool(*value))).collect()
    }

    #[test]
    fn every_protection_switch_needs_its_own_unlock_to_turn_off() {
        for (switch, unlock) in PROTECTED_SWITCHES {
            let on = switches(&[(switch, true), (unlock, false)]);
            let off = switches(&[(switch, false), (unlock, false)]);
            let unlocked = switches(&[(switch, true), (unlock, true)]);
            assert!(rejects_weakening(&on, &off).is_some(), "{switch}");
            assert!(rejects_weakening(&unlocked, &switches(&[(switch, false), (unlock, true)])).is_none(), "{switch}");
            assert!(rejects_weakening(&off, &off).is_none(), "{switch}");
            assert!(rejects_weakening(&off, &on).is_none(), "{switch}");
        }
        let dns_on = switches(&[(crate::PROTECTIVE_DNS_KEY, true), ("settingsUnlocked", true)]);
        assert!(rejects_weakening(&dns_on, &Map::new()).is_some());
    }

    #[test]
    fn the_delay_is_read_from_the_saved_settings() {
        assert_eq!(delay_of(None), 180_000);
        assert_eq!(delay_of(Some(&Map::new())), 180_000);
        let mut prefs = Map::new();
        prefs.insert(DELAY_KEY.to_string(), json!(259200000u64));
        assert_eq!(delay_of(Some(&prefs)), 259_200_000);
        prefs.insert(DELAY_KEY.to_string(), json!("5000"));
        assert_eq!(delay_of(Some(&prefs)), 5000);
        prefs.insert(DELAY_KEY.to_string(), json!("soon"));
        assert_eq!(delay_of(Some(&prefs)), 180_000);
    }

    #[test]
    fn starting_a_service_that_is_already_running_is_not_an_error() {
        assert!(already_running(Some(1056)));
        assert!(!already_running(Some(1060)));
        assert!(!already_running(None));
    }

    #[test]
    fn the_overlay_timeout_follows_the_same_rule_as_the_delay() {
        let with = |ms: Value, unlocked: bool| lists(json!({ "overlayTimeout": ms, "overlayUnlocked": unlocked }));
        let old = with(json!(300_000), false);
        assert!(rejects_weakening(&old, &with(json!(0), false)).is_some());
        assert!(rejects_weakening(&old, &lists(json!({}))).is_some());
        assert!(rejects_weakening(&old, &with(json!(300_000), false)).is_none());
        assert!(rejects_weakening(&lists(json!({})), &with(json!(30_000), false)).is_none());
        assert!(rejects_weakening(&lists(json!({})), &with(json!(0), false)).is_some());
        let unlocked = with(json!(300_000), true);
        assert!(rejects_weakening(&unlocked, &with(json!(7_000), false)).is_none());
    }

    #[test]
    fn the_delay_can_only_be_shortened_after_the_countdown_sets_its_flag() {
        let with = |delay: Value, unlocked: bool| lists(json!({ DELAY_KEY: delay, DELAY_UNLOCKED_KEY: unlocked }));
        let old = with(json!(259_200_000u64), false);
        assert!(rejects_weakening(&old, &with(json!(0), false)).is_some());
        assert!(rejects_weakening(&old, &with(json!(180_000), false)).is_some());
        assert!(rejects_weakening(&old, &lists(json!({}))).is_some());
        assert!(rejects_weakening(&old, &with(json!(259_200_000u64), false)).is_none());
        assert!(rejects_weakening(&old, &with(json!(604_800_000u64), false)).is_none());
        let unlocked = with(json!(259_200_000u64), true);
        assert!(rejects_weakening(&unlocked, &with(json!(1000), false)).is_none());
        assert!(rejects_weakening(&lists(json!({})), &with(json!(1000), false)).is_some());
    }

    #[test]
    fn the_service_refuses_a_one_step_shorter_delay_but_takes_the_two_step_one() {
        let (server, store) = memory_server(None);
        let pipe = |request: &Value| Ok(server.handle(request, None));
        let file = "savedPreferences.json";
        let long = json!({ DELAY_KEY: 259_200_000u64, DELAY_UNLOCKED_KEY: false }).to_string();
        let flagged = json!({ DELAY_KEY: 259_200_000u64, DELAY_UNLOCKED_KEY: true }).to_string();
        let shorter = json!({ DELAY_KEY: 1000, DELAY_UNLOCKED_KEY: true }).to_string();
        let shorter_cleared = json!({ DELAY_KEY: 1000, DELAY_UNLOCKED_KEY: false }).to_string();

        put_via(&pipe, file, &long).unwrap();
        assert!(matches!(put_via(&pipe, file, &shorter_cleared), Err(ServiceError::Rejected(_))));
        assert_eq!(store.read(file).as_deref(), Some(long.as_str()));
        put_via(&pipe, file, &flagged).unwrap();
        put_via(&pipe, file, &shorter).unwrap();
        put_via(&pipe, file, &shorter_cleared).unwrap();
        assert_eq!(store.read(file).as_deref(), Some(shorter_cleared.as_str()));
    }

    fn lists(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn blocked_items_only_leave_the_lists_after_the_delay() {
        let old = lists(json!({
            "blockedApps": [{ "processName": "Game.exe" }, "other.exe"],
            "blockedWebsites": ["Example.com", "b.com"],
            "allowedForUnblockApps": ["game.exe"],
            "allowedForUnblockWebsites": []
        }));
        let kept = old.clone();
        let app_gone = lists(json!({
            "blockedApps": ["other.exe"], "blockedWebsites": ["Example.com", "b.com"],
            "allowedForUnblockApps": [], "allowedForUnblockWebsites": []
        }));
        let site_gone = lists(json!({
            "blockedApps": [{ "processName": "Game.exe" }, "other.exe"], "blockedWebsites": ["b.com"],
            "allowedForUnblockApps": ["game.exe"], "allowedForUnblockWebsites": []
        }));
        let added = lists(json!({
            "blockedApps": [{ "processName": "Game.exe" }, "other.exe", "new.exe"],
            "blockedWebsites": ["Example.com", "b.com", "c.com"],
            "allowedForUnblockApps": ["game.exe"], "allowedForUnblockWebsites": []
        }));
        assert!(rejects_unblocking(&old, &kept, 1000).is_none());
        assert!(rejects_unblocking(&old, &added, 1000).is_none());
        assert!(rejects_unblocking(&old, &app_gone, 1000).is_none());
        assert!(rejects_unblocking(&old, &site_gone, 1000).is_some());
        assert!(rejects_unblocking(&old, &site_gone, 0).is_none());
        assert!(rejects_unblocking(&old, &Map::new(), 1000).is_some());
        assert!(rejects_unblocking(&Map::new(), &app_gone, 1000).is_none());
    }

    #[test]
    fn the_service_refuses_early_removals_from_the_block_lists() {
        let (server, store) = memory_server(None);
        let pipe = |request: &Value| Ok(server.handle(request, None));
        let blocks = json!({ "blockedWebsites": ["a.com", "b.com"], "allowedForUnblockWebsites": [] }).to_string();
        let one_left = json!({ "blockedWebsites": ["b.com"], "allowedForUnblockWebsites": [] }).to_string();
        let allowed = json!({ "blockedWebsites": ["a.com", "b.com"], "allowedForUnblockWebsites": ["a.com"] }).to_string();
        let file = "blockData.json";

        put_via(&pipe, file, &blocks).unwrap();
        assert!(matches!(put_via(&pipe, file, &one_left), Err(ServiceError::Rejected(_))));
        assert_eq!(store.read(file).as_deref(), Some(blocks.as_str()));
        put_via(&pipe, file, &allowed).unwrap();
        put_via(&pipe, file, &one_left).unwrap();

        put_via(&pipe, file, &blocks).unwrap();
        put_via(&pipe, "savedPreferences.json", &json!({ DELAY_KEY: 0 }).to_string()).unwrap();
        put_via(&pipe, file, &one_left).unwrap();
        assert_eq!(store.read(file).as_deref(), Some(one_left.as_str()));
    }

    #[test]
    fn unknown_files_and_bad_content_are_refused() {
        let (server, store) = memory_server(None);
        assert_eq!(server.handle(&json!({ "op": "get", "file": "../secret.txt" }), None)["ok"], false);
        assert_eq!(server.handle(&json!({ "op": "put", "file": "../secret.txt", "content": "{}" }), None)["ok"], false);
        assert_eq!(server.handle(&json!({ "op": "put", "file": "savedPreferences.json", "content": "not json" }), None)["ok"], false);
        assert_eq!(server.handle(&json!({ "op": "delete", "file": "savedPreferences.json" }), None)["ok"], false);
        assert!(store.0.lock().unwrap().is_empty());
        let (strangers, _) = memory_server(Some(PathBuf::from(r"C:\Program Files\EagleBlocker")));
        let from_elsewhere = strangers.handle(&json!({ "op": "get", "file": "savedPreferences.json" }), Some(Path::new(r"C:\Temp\x.exe")));
        assert_eq!(from_elsewhere["ok"], false);
    }

    #[test]
    fn the_service_keeps_the_settings_and_blocks_weakening() {
        let (server, store) = memory_server(None);
        let pipe = |request: &Value| Ok(server.handle(request, None));

        let on = serde_json::to_string(&prefs(true, false)).unwrap();
        let off = serde_json::to_string(&prefs(false, false)).unwrap();
        let unlocked = serde_json::to_string(&prefs(true, true)).unwrap();
        let unlocked_off = serde_json::to_string(&prefs(false, true)).unwrap();
        let file = "savedPreferences.json";

        assert_eq!(get_via(&pipe, file).unwrap(), None);
        put_via(&pipe, file, &on).unwrap();
        assert_eq!(get_via(&pipe, file).unwrap().as_deref(), Some(on.as_str()));
        assert!(matches!(put_via(&pipe, file, &off), Err(ServiceError::Rejected(_))));
        assert_eq!(get_via(&pipe, file).unwrap().as_deref(), Some(on.as_str()));
        put_via(&pipe, file, &unlocked).unwrap();
        put_via(&pipe, file, &unlocked_off).unwrap();
        assert_eq!(get_via(&pipe, file).unwrap().as_deref(), Some(unlocked_off.as_str()));
        put_via(&pipe, "blockData.json", "{\"apps\":[]}").unwrap();
        assert_eq!(store.read("blockData.json").as_deref(), Some("{\"apps\":[]}"));

        let unplugged = |_: &Value| Err(ServiceError::Unreachable("no service".to_string()));
        assert!(matches!(get_via(&unplugged, file), Err(ServiceError::Unreachable(_))));
    }
}
