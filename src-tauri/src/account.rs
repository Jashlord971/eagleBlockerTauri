use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetClassNameW, GetWindowTextW, PostMessageW, WM_CLOSE};

use crate::account_data;
use crate::approval;
use crate::firebase_ops::{self, Database,Device, Firebase, Paths, Session, Vault, WindowsVault};

const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const FIREBASE_SIGN_IN_URL: &str = "https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp";
pub const FIREBASE_API_KEY: &str = "AIzaSyCqjRdG5WP81uw9QRXZftrxGaZCVvpz24A";
const CLIENT_ID: Option<&str> = option_env!("EAGLE_GOOGLE_CLIENT_ID");
const CLIENT_SECRET: Option<&str> = option_env!("EAGLE_GOOGLE_CLIENT_SECRET");
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(180);
const ACCOUNT_FILE: &str = "account.json";
const DEVICE_CHECK_EVERY: Duration = Duration::from_secs(60 * 60);
static REPORTED: std::sync::Mutex<serde_json::Value> = std::sync::Mutex::new(serde_json::Value::Null);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Account {
    pub method: String,
    pub uid: Option<String>,
    pub email: Option<String>,
}

impl Account {
    pub fn guest() -> Account {
        Account { method: "guest".to_string(), uid: None, email: None }
    }
}

pub trait Files {
    fn read(&self, path: &PathBuf) -> Option<String>;
    fn write(&self, path: &PathBuf, content: &str) -> Result<(), String>;
}

impl Files for crate::RealMachine {
    fn read(&self, path: &PathBuf) -> Option<String> {
        crate::Machine::read_file(self, path).ok()
    }

    fn write(&self, path: &PathBuf, content: &str) -> Result<(), String> {
        crate::Machine::write_file(self, path, content)
    }
}

pub fn load(files: &dyn Files, path: &PathBuf) -> Option<Account> {
    serde_json::from_str(&files.read(path)?).ok()
}

fn save(files: &dyn Files, path: &PathBuf, account: &Account) -> Result<(), String> {
    let content = serde_json::to_string_pretty(account).map_err(|e| e.to_string())?;
    files.write(path, &content)?;
    crate::live_sync::account_changed();
    Ok(())
}

struct Client<'a> {
    id: &'a str,
    secret: &'a str,
}

trait SignInIo {
    fn random(&self) -> Result<[u8; 64], String>;
    fn redirect_uri(&self) -> String;
    fn open_browser(&self, url: &str) -> Result<(), String>;
    fn next_request(&self) -> Result<String, String>;
    fn exchange(&self, form: &[(&str, &str)]) -> Result<String, String>;
    fn firebase_sign_in(&self, body: &str) -> Result<String, String>;
}

fn authorization_url(client_id: &str, redirect_uri: &str, state: &str, verifier: &str) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid email")
        .append_pair("state", state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account")
        .finish();
    format!("{AUTHORIZE_URL}?{query}")
}

fn callback_code(request_line: &str, state: &str) -> Option<Result<String, String>> {
    let target = request_line.split_whitespace().nth(1)?;
    let url = url::Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    let value = |key: &str| url.query_pairs().find(|(name, _)| name == key).map(|(_, value)| value.into_owned());
    if value("state").as_deref() != Some(state) {
        return None;
    }
    if value("error").is_some() {
        return Some(Err("Google sign-in was cancelled".to_string()));
    }
    value("code").map(Ok)
}

fn text_field(reply: &str, key: &str) -> Option<String> {
    let reply: Value = serde_json::from_str(reply).ok()?;
    reply.get(key).and_then(Value::as_str).map(str::to_string)
}

fn firebase_request(google_id_token: &str, redirect_uri: &str) -> String {
    let post_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("id_token", google_id_token)
        .append_pair("providerId", "google.com")
        .finish();
    json!({ "postBody": post_body, "requestUri": redirect_uri, "returnSecureToken": true }).to_string()
}

struct SignedIn {
    account: Account,
    uid: String,
    email: String,
    session: Session,
}

fn signed_in_from_firebase_reply(reply: &str) -> Result<SignedIn, String> {
    let field = |key: &str| text_field(reply, key).ok_or_else(|| "Firebase sent an unreadable reply".to_string());
    let (uid, email) = (field("localId")?, field("email")?);
    let session = Session { id_token: field("idToken")?, refresh_token: field("refreshToken")? };
    let account = Account { method: "google".to_string(), uid: Some(uid.clone()), email: Some(email.clone()) };
    Ok(SignedIn { account, uid, email, session })
}

fn finish_sign_in(
    database: &dyn Database,
    files: &dyn Files,
    vault: &dyn Vault,
    paths: &Paths,
    device: &Device,
    signed_in: &SignedIn,
    adopt: &dyn Fn(&serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    let token = &signed_in.session.id_token;
    if firebase_ops::record_sign_in(database, &signed_in.uid, token, &signed_in.email, device)? {
        adopt(&database.get(&format!("users/{}", signed_in.uid), token)?)?;
    }
    firebase_ops::save_session(files, vault, &paths.session, &signed_in.session.refresh_token)?;
    save(files, &paths.account, &signed_in.account)
}

fn google_sign_in(io: &dyn SignInIo, client: &Client) -> Result<SignedIn, String> {
    let random = io.random()?;
    let verifier = URL_SAFE_NO_PAD.encode(&random[..48]);
    let state = URL_SAFE_NO_PAD.encode(&random[48..]);
    let redirect_uri = io.redirect_uri();
    io.open_browser(&authorization_url(client.id, &redirect_uri, &state, &verifier))?;
    let code = loop {
        if let Some(outcome) = callback_code(&io.next_request()?, &state) {
            break outcome?;
        }
    };
    let reply = io.exchange(&[
        ("client_id", client.id),
        ("client_secret", client.secret),
        ("code", &code),
        ("code_verifier", &verifier),
        ("redirect_uri", &redirect_uri),
        ("grant_type", "authorization_code"),
    ])?;
    let id_token = text_field(&reply, "id_token").ok_or("Google sent an unreadable reply")?;
    let reply = io.firebase_sign_in(&firebase_request(&id_token, &redirect_uri))?;
    signed_in_from_firebase_reply(&reply)
}

fn edge_path(folder: impl Fn(&str) -> Option<String>, exists: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(folder)
        .map(|root| PathBuf::from(root).join(r"Microsoft\Edge\Application\msedge.exe"))
        .find(|path| exists(path))
}

fn popup_arguments(url: &str) -> [String; 2] {
    [format!("--app={url}"), "--window-size=480,680".to_string()]
}

const CLOSE_ATTEMPTS: u32 = 30;
const SIGN_IN_PAGE_TITLE: &str = "Eagle Blocker sign-in";

struct OpenWindow {
    handle: isize,
    class: String,
    title: String,
}

trait Desktop {
    fn windows(&self) -> Vec<OpenWindow>;
    fn close(&self, handle: isize);
    fn pause(&self);
}

fn close_after<T>(desktop: &dyn Desktop, outcome: T) -> T {
    close_sign_in_window(desktop);
    outcome
}

fn close_sign_in_window(desktop: &dyn Desktop) -> bool {
    for _ in 0..CLOSE_ATTEMPTS {
        let popups: Vec<isize> = desktop
            .windows()
            .into_iter()
            .filter(|window| window.class.starts_with("Chrome_WidgetWin") && window.title == SIGN_IN_PAGE_TITLE)
            .map(|window| window.handle)
            .collect();
        if !popups.is_empty() {
            popups.into_iter().for_each(|handle| desktop.close(handle));
            return true;
        }
        desktop.pause();
    }
    false
}

struct RealDesktop;

unsafe extern "system" fn collect_window(window: HWND, found: LPARAM) -> BOOL {
    let found = &mut *(found.0 as *mut Vec<OpenWindow>);
    let mut class = [0u16; 64];
    let mut title = [0u16; 128];
    let class_length = GetClassNameW(window, &mut class).max(0) as usize;
    let title_length = GetWindowTextW(window, &mut title).max(0) as usize;
    found.push(OpenWindow {
        handle: window.0 as isize,
        class: String::from_utf16_lossy(&class[..class_length]),
        title: String::from_utf16_lossy(&title[..title_length]),
    });
    BOOL(1)
}

impl Desktop for RealDesktop {
    fn windows(&self) -> Vec<OpenWindow> {
        let mut found: Vec<OpenWindow> = Vec::new();
        let _ = unsafe { EnumWindows(Some(collect_window), LPARAM(&mut found as *mut _ as isize)) };
        found
    }

    fn close(&self, handle: isize) {
        let _ = unsafe { PostMessageW(HWND(handle as *mut _), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }

    fn pause(&self) {
        thread::sleep(Duration::from_millis(100));
    }
}

struct RealSignIn {
    app_handle: tauri::AppHandle,
    listener: TcpListener,
    port: u16,
    deadline: Instant,
}

impl RealSignIn {
    fn new(app_handle: tauri::AppHandle) -> Result<RealSignIn, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        Ok(RealSignIn { app_handle, listener, port, deadline: Instant::now() + SIGN_IN_TIMEOUT })
    }
}

impl SignInIo for RealSignIn {
    fn random(&self) -> Result<[u8; 64], String> {
        let mut bytes = [0u8; 64];
        getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
        Ok(bytes)
    }

    fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn open_browser(&self, url: &str) -> Result<(), String> {
        use tauri::Manager;
        if let Some(edge) = edge_path(|name| std::env::var(name).ok(), |path| path.exists()) {
            if std::process::Command::new(edge).args(popup_arguments(url)).spawn().is_ok() {
                return Ok(());
            }
        }
        tauri::api::shell::open(&self.app_handle.shell_scope(), url, None).map_err(|e| e.to_string())
    }

    fn next_request(&self) -> Result<String, String> {
        while Instant::now() < self.deadline {
            let Ok((mut stream, _)) = self.listener.accept() else {
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut line = String::new();
            if BufReader::new((&mut stream).take(8192)).read_line(&mut line).is_err() {
                continue;
            }
            let body = format!("<title>{SIGN_IN_PAGE_TITLE}</title><p>You can close this window and return to Eagle Blocker.</p>");
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            return Ok(line);
        }
        Err("Google sign-in timed out".to_string())
    }

    fn exchange(&self, form: &[(&str, &str)]) -> Result<String, String> {
        ureq::post(TOKEN_URL)
            .timeout(Duration::from_secs(20))
            .send_form(form)
            .map_err(|e| format!("Google would not finish the sign-in: {e}"))?
            .into_string()
            .map_err(|e| e.to_string())
    }

    fn firebase_sign_in(&self, body: &str) -> Result<String, String> {
        ureq::post(FIREBASE_SIGN_IN_URL)
            .query("key", FIREBASE_API_KEY)
            .set("Content-Type", "application/json")
            .timeout(Duration::from_secs(20))
            .send_string(body)
            .map_err(|_| "Firebase would not accept the sign-in".to_string())?
            .into_string()
            .map_err(|e| e.to_string())
    }
}

fn account_path(app_handle: &tauri::AppHandle) -> Result<PathBuf, String> {
    crate::get_app_file_path(app_handle, ACCOUNT_FILE)
}

pub fn signed_in(app_handle: &tauri::AppHandle) -> bool {
    account_path(app_handle).ok().and_then(|path| load(&crate::RealMachine, &path)).is_some()
}

static LOGGING_OUT: AtomicBool = AtomicBool::new(false);

fn clear_and_forget(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let _sync = crate::live_sync::lock();
    release_account(app_handle)?;
    account_data::sign_out(&account_data::RealDevice { app_handle: app_handle.clone() })?;
    let _guard = crate::accountability::lock()?;
    firebase_ops::forget(&crate::RealMachine, &paths(app_handle)?)
}

const APP_FOLDER: &str = "com.eagleblocker.app";

fn files_in(app_data: &std::path::Path) -> (Paths, PathBuf) {
    let folder = app_data.join(APP_FOLDER);
    let paths = Paths { account: folder.join(ACCOUNT_FILE), session: folder.join("session.dat") };
    (paths, folder.join("device.id"))
}

pub fn report_removal() -> Result<(), String> {
    let app_data = std::env::var_os("APPDATA").ok_or("no app data folder")?;
    let (paths, device_path) = files_in(std::path::Path::new(&app_data));
    let Some(id) = Files::read(&crate::RealMachine, &device_path) else {
        return Ok(());
    };
    let device = Device { id: id.trim().to_string(), name: String::new() };
    let database = Firebase { api_key: FIREBASE_API_KEY };
    firebase_ops::report_removal(&database, &crate::RealMachine, &WindowsVault, &paths, &device)
}

fn release_account(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let database = Firebase { api_key: FIREBASE_API_KEY };
    let paths = paths(app_handle)?;
    let device = this_device(app_handle)?;
    let _guard = crate::accountability::lock()?;
    firebase_ops::release_device(&database, &crate::RealMachine, &WindowsVault, &paths, &device)
        .map_err(|e| format!("Could not log out, check your internet connection and try again ({e})"))
}

pub fn log_out(app_handle: &tauri::AppHandle) {
    if LOGGING_OUT.swap(true, Ordering::SeqCst) {
        return;
    }
    let app_handle = app_handle.clone();
    thread::spawn(move || {
        match clear_and_forget(&app_handle) {
            Ok(()) => show_sign_in(&app_handle),
            Err(e) => {
                eprintln!("logout: {e}");
                let _ = tauri::Manager::emit_all(&app_handle, "logout-failed", e);
            }
        }
        LOGGING_OUT.store(false, Ordering::SeqCst);
    });
}

pub fn show_sign_in(app_handle: &tauri::AppHandle) {
    if let Some(main) = tauri::Manager::get_window(app_handle, "main") {
        let _ = main.eval("window.location.replace('signIn.html')");
    }
}

fn forget_earlier_requests(app_handle: &tauri::AppHandle) {
    let _ = crate::cancel_countdown_timer(approval::LOGOUT.to_string(), app_handle.clone());
}

#[tauri::command]
pub fn get_account(app_handle: tauri::AppHandle) -> Result<Option<Account>, String> {
    Ok(load(&crate::RealMachine, &account_path(&app_handle)?))
}

#[tauri::command]
pub fn continue_without_details(app_handle: tauri::AppHandle) -> Result<(), String> {
    save(&crate::RealMachine, &account_path(&app_handle)?, &Account::guest())?;
    resume_enforcement(&app_handle)
}

fn resume_enforcement(app_handle: &tauri::AppHandle) -> Result<(), String> {
    account_data::resume(&account_data::RealDevice { app_handle: app_handle.clone() })?;
    crate::ensure_service_running(app_handle.clone());
    Ok(())
}

#[tauri::command]
pub async fn sign_in_with_google(app_handle: tauri::AppHandle) -> Result<(), String> {
    let (Some(id), Some(secret)) = (CLIENT_ID, CLIENT_SECRET) else {
        return Err("Google sign-in is not set up in this build yet".to_string());
    };
    let paths = paths(&app_handle)?;
    let device = this_device(&app_handle)?;
    let main_window = tauri::Manager::get_window(&app_handle, "main");
    let handle = app_handle.clone();
    let local = account_data::RealDevice { app_handle: app_handle.clone() };
    crate::account_release::forget();
    tauri::async_runtime::spawn_blocking(move || {
        let outcome = google_sign_in(&RealSignIn::new(app_handle)?, &Client { id, secret });
        let signed_in = close_after(&RealDesktop, outcome)?;
        let database = Firebase { api_key: FIREBASE_API_KEY };
        crate::pc_account::check(&paths.account)?;
        let token = &signed_in.session.id_token;
        let holder = database.get(&format!("users/{}/device/id", signed_in.uid), token)?;
        let freeing = crate::account_release::before_sign_in(&holder, token, &device.id);
        finish_sign_in(&database, &crate::RealMachine, &WindowsVault, &paths, &device, &signed_in, &|saved| {
            account_data::adopt(&local, saved)
        })
        .map_err(|refusal| crate::account_release::explained(refusal, freeing.as_deref()))?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string())??;
    forget_earlier_requests(&handle);
    let resumed = handle.clone();
    tauri::async_runtime::spawn_blocking(move || resume_enforcement(&resumed))
        .await
        .map_err(|e| e.to_string())??;
    if let Some(window) = main_window {
        let _ = window.set_focus();
    }
    Ok(())
}

pub fn paths(app_handle: &tauri::AppHandle) -> Result<Paths, String> {
    Ok(Paths { account: account_path(app_handle)?, session: crate::get_app_file_path(app_handle, "session.dat")? })
}

fn this_device(app_handle: &tauri::AppHandle) -> Result<Device, String> {
    let path = crate::get_app_file_path(app_handle, "device.id")?;
    let name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".to_string());
    firebase_ops::device(&crate::RealMachine, &path, name, || {
        if let Some(machine) = machine_guid() {
            let user = format!(r"{}\{}", std::env::var("USERDOMAIN").unwrap_or_default(), std::env::var("USERNAME").unwrap_or_default());
            return Ok(stable_id(&machine, &user));
        }
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
        Ok(bytes)
    })
}

fn machine_guid() -> Option<String> {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", winreg::enums::KEY_READ | winreg::enums::KEY_WOW64_64KEY)
        .and_then(|key| key.get_value::<String, _>("MachineGuid"))
        .ok()
        .filter(|guid| !guid.is_empty())
}

fn stable_id(machine: &str, user: &str) -> [u8; 16] {
    let digest = Sha256::digest(format!("{machine}|{}", user.to_lowercase()).as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

pub fn check_now(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let database = crate::live_cache::Live { real: Firebase { api_key: FIREBASE_API_KEY }, heard: &crate::live_cache::HEARD };
    let signed_out = paths(app_handle).and_then(|paths| {
        let device = this_device(app_handle)?;
        let report = crate::accountability::report(app_handle);
        let _guard = crate::accountability::lock()?;
        let mut reported = REPORTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_millis() as u64)
            .unwrap_or_default();
        firebase_ops::check_device(&database, &crate::RealMachine, &WindowsVault, &paths, &device, &report, &mut reported, now)
    })?;
    if signed_out {
        show_sign_in(app_handle);
    } else if load(&crate::RealMachine, &account_path(app_handle).unwrap_or_default())
        .is_some_and(|account| account.uid.is_some())
    {
        crate::accountability::sync_now(app_handle)?;
        report_delay(app_handle)?;
    }
    Ok(())
}

fn report_delay(app_handle: &tauri::AppHandle) -> Result<(), String> {
    let preferences = crate::read_preferences_file(&crate::get_preferences_path(app_handle)?)?;
    let device = this_device(app_handle)?;
    let (uid, token) = crate::accountability::with_cloud(app_handle, |_, me, _| Ok((me.uid.clone(), me.token.clone())))?;
    crate::account_release::report_delay(&uid, &token, &device.id, delay_to_report(&preferences));
    Ok(())
}

pub fn report_delay_now(app_handle: &tauri::AppHandle) {
    let app_handle = app_handle.clone();
    thread::spawn(move || {
        if let Err(e) = report_delay(&app_handle) {
            eprintln!("delay report: {e}");
        }
    });
}

fn delay_to_report(preferences: &serde_json::Map<String, serde_json::Value>) -> u64 {
    preferences
        .get("timerInfo")
        .and_then(|timers| timers.get(crate::DELAY_SETTINGS))
        .and_then(|entry| entry.get("targetTimeout"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| crate::service::delay_of(Some(preferences)))
}

pub fn watch_device(app_handle: tauri::AppHandle) {
    thread::spawn(move || loop {
        if let Err(e) = check_now(&app_handle) {
            eprintln!("device check: {}", e);
        }
        thread::sleep(DEVICE_CHECK_EVERY);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeFiles(RefCell<HashMap<PathBuf, String>>);

    #[test]
    fn the_server_is_told_the_delay_a_countdown_is_heading_to() {
        let saved = |value: Value| value.as_object().cloned().unwrap();
        assert_eq!(delay_to_report(&saved(json!({ "delayTimeOut": 180000 }))), 180000);
        assert_eq!(
            delay_to_report(&saved(json!({ "delayTimeOut": 180000, "timerInfo": { "delayTimeOut": { "targetTimeout": 0 } } }))),
            0
        );
        assert_eq!(
            delay_to_report(&saved(json!({ "delayTimeOut": 180000, "timerInfo": { "logout": { "targetTimeout": null } } }))),
            180000
        );
    }

    #[test]
    fn the_uninstall_report_reads_the_files_the_app_writes() {
        let config: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["tauri"]["bundle"]["identifier"], json!(APP_FOLDER));

        let (paths, device) = files_in(Path::new("data"));

        let folder = Path::new("data").join(APP_FOLDER);
        assert_eq!(paths.account, folder.join("account.json"));
        assert_eq!(paths.session, folder.join("session.dat"));
        assert_eq!(device, folder.join("device.id"));
    }

    #[test]
    fn a_reinstall_gets_the_same_id_but_another_pc_or_windows_user_does_not() {
        assert_eq!(stable_id("pc", r"D\Amy"), stable_id("pc", r"d\amy"));
        assert_ne!(stable_id("pc", r"D\amy"), stable_id("other", r"D\amy"));
        assert_ne!(stable_id("pc", r"D\amy"), stable_id("pc", r"D\ben"));
    }

    impl Files for FakeFiles {
        fn read(&self, path: &PathBuf) -> Option<String> {
            self.0.borrow().get(path).cloned()
        }

        fn write(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.0.borrow_mut().insert(path.clone(), content.to_string());
            Ok(())
        }
    }

    struct FakeSignIn {
        requests: RefCell<Vec<&'static str>>,
        opened: RefCell<String>,
        form: RefCell<HashMap<String, String>>,
        firebase_body: RefCell<String>,
        firebase_reply: String,
    }

    impl FakeSignIn {
        fn new(requests: &[&'static str], firebase_reply: String) -> FakeSignIn {
            FakeSignIn {
                requests: RefCell::new(requests.to_vec()),
                opened: RefCell::default(),
                form: RefCell::default(),
                firebase_body: RefCell::default(),
                firebase_reply,
            }
        }
    }

    impl SignInIo for FakeSignIn {
        fn random(&self) -> Result<[u8; 64], String> {
            Ok([0; 64])
        }

        fn redirect_uri(&self) -> String {
            "http://127.0.0.1:5000".to_string()
        }

        fn open_browser(&self, url: &str) -> Result<(), String> {
            *self.opened.borrow_mut() = url.to_string();
            Ok(())
        }

        fn next_request(&self) -> Result<String, String> {
            let mut requests = self.requests.borrow_mut();
            if requests.is_empty() {
                return Err("Google sign-in timed out".to_string());
            }
            Ok(requests.remove(0).to_string())
        }

        fn exchange(&self, form: &[(&str, &str)]) -> Result<String, String> {
            *self.form.borrow_mut() = form.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect();
            Ok(r#"{"id_token":"google-token"}"#.to_string())
        }

        fn firebase_sign_in(&self, body: &str) -> Result<String, String> {
            *self.firebase_body.borrow_mut() = body.to_string();
            Ok(self.firebase_reply.clone())
        }
    }

    const CLIENT: Client = Client { id: "app-id", secret: "app-secret" };
    const STATE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    fn firebase_reply() -> String {
        json!({ "localId": "user-1", "email": "person@example.com", "idToken": "id", "refreshToken": "refresh" }).to_string()
    }

    #[test]
    fn a_saved_account_is_read_back_and_a_missing_or_damaged_one_is_not() {
        let files = FakeFiles::default();
        let path = PathBuf::from(r"C:\fake\account.json");
        assert_eq!(load(&files, &path), None);

        save(&files, &path, &Account::guest()).unwrap();
        assert_eq!(load(&files, &path), Some(Account::guest()));

        files.write(&path, "not json").unwrap();
        assert_eq!(load(&files, &path), None);
    }

    #[test]
    fn google_sign_in_returns_the_account_and_proves_it_started_the_request() {
        let io = FakeSignIn::new(
            &[
                "GET /favicon.ico HTTP/1.1",
                "GET /?state=someone-else&code=stolen HTTP/1.1",
                "GET /?state=AAAAAAAAAAAAAAAAAAAAAA&code=real-code HTTP/1.1",
            ],
            firebase_reply(),
        );

        let signed_in = google_sign_in(&io, &CLIENT).unwrap();

        assert_eq!(signed_in.account.method, "google");
        assert_eq!(signed_in.account.uid.as_deref(), Some("user-1"));
        assert_eq!(signed_in.account.email.as_deref(), Some("person@example.com"));
        assert_eq!(signed_in.session.refresh_token, "refresh");
        assert!(io.firebase_body.borrow().contains("id_token=google-token&providerId=google.com"));
        let form = io.form.borrow();
        assert_eq!(form["code"], "real-code");
        assert_eq!(form["redirect_uri"], "http://127.0.0.1:5000");
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes()));
        let opened = io.opened.borrow();
        assert!(opened.starts_with(AUTHORIZE_URL));
        assert!(opened.contains(&format!("code_challenge={challenge}")));
        assert!(opened.contains(&format!("state={STATE}")));
        assert!(!opened.contains("app-secret"));
    }

    #[test]
    fn cancelling_or_never_answering_does_not_sign_in() {
        let cancelled = FakeSignIn::new(&["GET /?state=AAAAAAAAAAAAAAAAAAAAAA&error=access_denied HTTP/1.1"], String::new());
        assert_eq!(google_sign_in(&cancelled, &CLIENT).err(), Some("Google sign-in was cancelled".to_string()));
        assert!(cancelled.form.borrow().is_empty());

        let silent = FakeSignIn::new(&[], String::new());
        assert_eq!(google_sign_in(&silent, &CLIENT).err(), Some("Google sign-in timed out".to_string()));
    }

    #[test]
    fn edge_is_found_in_either_program_folder_or_not_at_all() {
        let folder = |name: &str| Some(format!(r"C:\{name}"));
        let found = edge_path(folder, |path| path.starts_with(r"C:\ProgramFiles")).unwrap();
        assert_eq!(found, PathBuf::from(r"C:\ProgramFiles\Microsoft\Edge\Application\msedge.exe"));
        assert_eq!(edge_path(folder, |_| false), None);
        assert_eq!(edge_path(|_| None, |_| true), None);
    }

    #[test]
    fn the_sign_in_window_opens_without_tabs_or_an_address_bar() {
        let arguments = popup_arguments("https://example.com/?a=1&b=2");
        assert_eq!(arguments[0], "--app=https://example.com/?a=1&b=2");
    }

    struct FakeDesktop {
        open: Vec<(isize, &'static str, &'static str)>,
        closed: RefCell<Vec<isize>>,
        pauses: RefCell<u32>,
    }

    impl Desktop for FakeDesktop {
        fn windows(&self) -> Vec<OpenWindow> {
            self.open
                .iter()
                .map(|(handle, class, title)| OpenWindow { handle: *handle, class: class.to_string(), title: title.to_string() })
                .collect()
        }

        fn close(&self, handle: isize) {
            self.closed.borrow_mut().push(handle);
        }

        fn pause(&self) {
            *self.pauses.borrow_mut() += 1;
        }
    }

    fn desktop(open: Vec<(isize, &'static str, &'static str)>) -> FakeDesktop {
        FakeDesktop { open, closed: RefCell::default(), pauses: RefCell::default() }
    }

    #[test]
    fn only_the_sign_in_popup_is_closed() {
        let desktop = desktop(vec![
            (1, "Chrome_WidgetWin_1", "Eagle Blocker sign-in - Microsoft Edge"),
            (2, "Chrome_WidgetWin_1", "Eagle Blocker sign-in"),
            (3, "Window Class", "Eagle Blocker sign-in"),
            (4, "Chrome_WidgetWin_1", "Inbox"),
        ]);

        assert!(close_sign_in_window(&desktop));
        assert_eq!(*desktop.closed.borrow(), vec![2]);
    }

    #[test]
    fn the_popup_closes_even_when_the_sign_in_fails() {
        let desktop = desktop(vec![(2, "Chrome_WidgetWin_1", SIGN_IN_PAGE_TITLE)]);

        let outcome: Result<(), String> = close_after(&desktop, Err("refused".to_string()));

        assert_eq!(outcome, Err("refused".to_string()));
        assert_eq!(*desktop.closed.borrow(), vec![2]);
    }

    #[test]
    fn a_popup_that_never_appears_is_given_up_on() {
        let desktop = desktop(vec![(1, "Chrome_WidgetWin_1", "Inbox")]);

        assert!(!close_sign_in_window(&desktop));
        assert!(desktop.closed.borrow().is_empty());
        assert_eq!(*desktop.pauses.borrow(), CLOSE_ATTEMPTS);
    }

    #[test]
    fn a_firebase_reply_without_a_user_does_not_sign_in() {
        for bad in ["{}", "not json", r#"{"email":"person@example.com"}"#] {
            assert!(signed_in_from_firebase_reply(bad).is_err(), "{bad}");
        }
    }
}
