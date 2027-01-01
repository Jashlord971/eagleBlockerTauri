use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Map, Value};

use tauri::Manager;

use crate::service_parachute::{self, Restore};
use crate::{service, SERVICE_KEY, SERVICE_UNLOCKED};

pub const OVERLAY_CODE: &str = "service-down";
const CHECK_EVERY: Duration = Duration::from_secs(5);
const FAILURES_BEFORE_OVERLAY: u32 = 2;
const WAIT_FOR_START_SECONDS: u32 = 20;

pub static DOWN: AtomicBool = AtomicBool::new(false);

fn flag(preferences: &Map<String, Value>, key: &str) -> bool {
    preferences.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub fn is_on(preferences: &Map<String, Value>) -> bool {
    flag(preferences, SERVICE_KEY)
}

pub fn wanted(preferences: &Map<String, Value>) -> bool {
    is_on(preferences) && !flag(preferences, SERVICE_UNLOCKED) && !crate::signed_out(preferences)
}

pub fn gate(preferences: &Map<String, Value>, installed: bool) -> Result<(), String> {
    if installed && !is_on(preferences) {
        Err("turn on Protective Service first".to_string())
    } else {
        Ok(())
    }
}

pub fn may_turn_off(preferences: &Map<String, Value>) -> Result<(), String> {
    let others = [crate::PROTECTIVE_DNS_KEY, crate::WATCHDOG_KEY, crate::CONTENT_KEY, crate::SCREEN_KEY];
    if others.iter().any(|key| flag(preferences, key)) {
        Err("turn off the other protections first".to_string())
    } else {
        Ok(())
    }
}

pub fn needed_already(preferences: &Map<String, Value>) -> bool {
    !is_on(preferences) && may_turn_off(preferences).is_err()
}

pub trait Control {
    fn running(&self) -> bool;
    fn start_quietly(&self) -> bool;
}

struct Windows;

impl Control for Windows {
    fn running(&self) -> bool {
        service::state() == service::Condition::Running
    }

    fn start_quietly(&self) -> bool {
        let (program, args) = service::start_command();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::run_hidden_output(&program, &args).is_ok_and(|output| output.status.success())
    }
}

pub fn needs_overlay(control: &dyn Control, wanted: bool, excused: bool, failures: &mut u32) -> bool {
    if !wanted || control.running() || control.start_quietly() || excused {
        *failures = 0;
        return false;
    }
    *failures += 1;
    *failures >= FAILURES_BEFORE_OVERLAY
}

const NOTICE_TITLE: &str = "Eagle Blocker protection stopped";
const NOTICE_DETAIL_LIMIT: usize = 400;

#[derive(Debug, PartialEq)]
pub enum Response {
    Cover,
    Tell,
    Recover,
    Nothing,
}

pub fn without_details(account: Option<&crate::account::Account>) -> bool {
    account.is_some_and(|account| *account == crate::account::Account::guest())
}

pub fn response(down: bool, failures: u32, guest: bool, covered: bool, told: bool) -> Response {
    if down && !guest {
        Response::Cover
    } else if down && !told {
        Response::Tell
    } else if !down && failures == 0 && (covered || told) {
        Response::Recover
    } else {
        Response::Nothing
    }
}

pub fn notice(state: &service::Condition, detail: &str) -> String {
    let found = match state {
        service::Condition::Missing => "not installed",
        service::Condition::Stopped => "stopped",
        service::Condition::Running => "running",
    };
    let detail: String = detail.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(NOTICE_DETAIL_LIMIT).collect();
    let error = if detail.is_empty() { "Windows gave no further details".to_string() } else { detail };
    format!(
        "The background service that guards your protections is not running and could not be started.\n\nService: {} ({found})\nError: {error}",
        service::SERVICE_NAME
    )
}

fn start_error() -> String {
    let (program, args) = service::start_command();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match crate::run_hidden_output(&program, &args) {
        Ok(output) => format!("{} {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)),
        Err(error) => error.to_string(),
    }
}

fn signed_in_without_details(app_handle: &tauri::AppHandle) -> bool {
    crate::account::paths(app_handle)
        .is_ok_and(|paths| without_details(crate::account::load(&crate::RealMachine, &paths.account).as_ref()))
}

pub fn restore_command(state: &service::Condition, exe: &str) -> Option<String> {
    let name = service::SERVICE_NAME;
    match state {
        service::Condition::Running => None,
        service::Condition::Stopped => Some(format!("sc.exe config {name} start= auto & sc.exe start {name}")),
        service::Condition::Missing => Some(format!(r#""{exe}" --install-service"#)),
    }
}

pub fn watch(app_handle: tauri::AppHandle) {
    let Ok(exe) = std::env::current_exe() else { return };
    if !service::protected_install_path(&exe) {
        return;
    }
    thread::spawn(move || {
        let mut failures = 0;
        let mut told = false;
        loop {
            let preferences = crate::get_preferences_path(&app_handle)
                .and_then(|path| crate::read_preferences_file(&path))
                .unwrap_or_default();
            let grant = service_parachute::grant_path(&app_handle).ok();
            let excused = grant
                .as_ref()
                .is_some_and(|path| service_parachute::excused(&crate::RealMachine, path, crate::clock_now()));
            if let Some(path) = grant.as_ref().filter(|_| Windows.running()) {
                service_parachute::end(&crate::RealMachine, path);
            }
            let down = needs_overlay(&Windows, wanted(&preferences), excused, &mut failures);
            let guest = down && signed_in_without_details(&app_handle);
            let covered = DOWN.load(Ordering::SeqCst);
            match response(down, failures, guest, covered, told) {
                Response::Cover => {
                    let shown = app_handle
                        .get_window(crate::OVERLAY_LABEL)
                        .is_some_and(|window| window.is_visible().unwrap_or(false));
                    if !DOWN.swap(true, Ordering::SeqCst) || !shown {
                        let arguments = serde_json::json!({ "displayName": "", "processName": "", "code": OVERLAY_CODE });
                        let _ = crate::show_overlay(&app_handle, arguments);
                    }
                }
                Response::Tell => {
                    told = true;
                    if DOWN.swap(false, Ordering::SeqCst) {
                        crate::close_overlay_window(app_handle.clone());
                    }
                    let text = notice(&service::state(), &start_error());
                    tauri::api::dialog::message(None::<&tauri::Window>, NOTICE_TITLE, text);
                }
                Response::Recover => {
                    told = false;
                    crate::reload_from_service();
                    if DOWN.swap(false, Ordering::SeqCst) {
                        crate::close_overlay_window(app_handle.clone());
                    }
                }
                Response::Nothing => {}
            }
            thread::sleep(CHECK_EVERY);
        }
    });
}

#[tauri::command]
pub async fn restore_service(window: tauri::Window) -> Result<(), String> {
    if !crate::is_overlay_label(window.label()) {
        return Err("only the overlay can restore the service".to_string());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.to_string_lossy().replace('"', "");
    let Some(command) = restore_command(&service::state(), &exe) else { return Ok(()) };
    let restore = tauri::async_runtime::spawn_blocking(move || restore_now(&command))
        .await
        .map_err(|e| e.to_string())??;
    service_parachute::note(&restore);
    match restore {
        Restore::Restored => Ok(()),
        Restore::Declined => Err("Administrator access was not given.".to_string()),
        Restore::Failed => Err("The service still did not start.".to_string()),
    }
}

fn restore_now(command: &str) -> Result<Restore, String> {
    let script = service_parachute::restore_script(command);
    let output = crate::run_hidden_output("powershell", &["-NoProfile", "-NonInteractive", "-Command", &script])
        .map_err(|e| e.to_string())?;
    let exit = output.status.code();
    let mut running = Windows.running();
    let mut waited = 0;
    while !running && service_parachute::outcome(exit, false) == Restore::Failed && waited < WAIT_FOR_START_SECONDS {
        thread::sleep(Duration::from_secs(1));
        running = Windows.running();
        waited += 1;
    }
    Ok(service_parachute::outcome(exit, running))
}

#[tauri::command]
pub async fn start_protective_service(app_handle: tauri::AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    if !service::protected_install_path(&exe) {
        return Err("Protective Service can only be turned on from an installed copy of the app".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || crate::bring_service_up(&exe).map_err(crate::admin::declined))
        .await
        .map_err(|e| e.to_string())??;
    crate::store_preference(SERVICE_UNLOCKED.to_string(), Value::Bool(false), app_handle.clone())?;
    crate::store_preference(SERVICE_KEY.to_string(), Value::Bool(true), app_handle)
}

pub fn stop(app_handle: tauri::AppHandle) -> Result<(), String> {
    let preferences = crate::read_preferences_file(&crate::get_preferences_path(&app_handle)?)?;
    if !flag(&preferences, SERVICE_UNLOCKED) {
        return Err("Protective Service is locked".to_string());
    }
    may_turn_off(&preferences)?;
    crate::store_preference(SERVICE_KEY.to_string(), Value::Bool(false), app_handle.clone())?;
    crate::store_preference(SERVICE_UNLOCKED.to_string(), Value::Bool(false), app_handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::Cell;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    #[test]
    fn a_user_without_details_is_told_once_and_never_covered() {
        assert_eq!(response(true, 2, true, false, false), Response::Tell);
        assert_eq!(response(true, 3, true, false, true), Response::Nothing);
        assert_eq!(response(false, 0, false, false, true), Response::Recover);
        assert_eq!(response(false, 1, false, false, true), Response::Nothing);
    }

    #[test]
    fn a_signed_in_user_is_still_covered_until_the_service_returns() {
        assert_eq!(response(true, 2, false, false, false), Response::Cover);
        assert_eq!(response(true, 3, false, true, false), Response::Cover);
        assert_eq!(response(false, 0, false, true, false), Response::Recover);
        assert_eq!(response(false, 0, false, false, false), Response::Nothing);
    }

    #[test]
    fn only_the_sign_in_without_details_counts() {
        assert!(without_details(Some(&crate::account::Account::guest())));
        let google = crate::account::Account { method: "google".to_string(), uid: Some("u1".to_string()), email: None };
        assert!(!without_details(Some(&google)));
        assert!(!without_details(None));
    }

    #[test]
    fn the_notice_says_what_failed_and_why() {
        let text = notice(&service::Condition::Stopped, "[SC] StartService FAILED 1058:\r\n\r\nThe service is disabled.");
        assert!(text.contains("(stopped)"));
        assert!(text.contains("Error: [SC] StartService FAILED 1058: The service is disabled."));
        assert!(notice(&service::Condition::Missing, "  ").contains("Windows gave no further details"));
    }

    struct Fake {
        running: bool,
        startable: bool,
        starts: Cell<u32>,
    }

    impl Control for Fake {
        fn running(&self) -> bool {
            self.running
        }
        fn start_quietly(&self) -> bool {
            self.starts.set(self.starts.get() + 1);
            self.startable
        }
    }

    fn fake(running: bool, startable: bool) -> Fake {
        Fake { running, startable, starts: Cell::new(0) }
    }

    #[test]
    fn a_stopped_service_is_started_without_bothering_anyone() {
        let control = fake(false, true);
        let mut failures = 0;
        assert!(!needs_overlay(&control, true, false, &mut failures));
        assert_eq!(control.starts.get(), 1);
    }

    #[test]
    fn the_screen_is_covered_only_after_the_service_fails_to_start_twice() {
        let control = fake(false, false);
        let mut failures = 0;
        assert!(!needs_overlay(&control, true, false, &mut failures));
        assert!(needs_overlay(&control, true, false, &mut failures));
        assert!(!needs_overlay(&fake(true, false), true, false, &mut failures));
        assert_eq!(failures, 0);
    }

    #[test]
    fn an_override_hides_the_overlay_but_the_service_is_still_retried() {
        let control = fake(false, false);
        let mut failures = 1;
        assert!(!needs_overlay(&control, true, true, &mut failures));
        assert_eq!((control.starts.get(), failures), (1, 0));
    }

    #[test]
    fn nothing_is_started_when_the_service_is_not_wanted() {
        let control = fake(false, false);
        let mut failures = 1;
        assert!(!needs_overlay(&control, false, false, &mut failures));
        assert_eq!((control.starts.get(), failures), (0, 0));
    }

    #[test]
    fn it_is_wanted_only_while_on_locked_and_signed_in() {
        assert!(wanted(&map(json!({ SERVICE_KEY: true }))));
        assert!(!wanted(&map(json!({}))));
        assert!(!wanted(&map(json!({ SERVICE_KEY: true, SERVICE_UNLOCKED: true }))));
        assert!(!wanted(&map(json!({ SERVICE_KEY: true, crate::SIGNED_OUT_KEY: true }))));
    }

    #[test]
    fn an_installed_copy_needs_it_before_any_other_protection() {
        assert!(gate(&map(json!({})), true).is_err());
        assert!(gate(&map(json!({ SERVICE_KEY: true })), true).is_ok());
        assert!(gate(&map(json!({})), false).is_ok());
    }

    #[test]
    fn it_cannot_be_turned_off_while_another_protection_is_on() {
        assert!(may_turn_off(&map(json!({ crate::PROTECTIVE_DNS_KEY: true }))).is_err());
        assert!(may_turn_off(&map(json!({ SERVICE_KEY: true }))).is_ok());
    }

    #[test]
    fn protections_already_on_bring_the_switch_on() {
        assert!(needed_already(&map(json!({ crate::SCREEN_KEY: true }))));
        assert!(!needed_already(&map(json!({}))));
        assert!(!needed_already(&map(json!({ crate::SCREEN_KEY: true, SERVICE_KEY: true }))));
    }

    #[test]
    fn restoring_enables_a_disabled_service_and_installs_a_removed_one() {
        let exe = r"C:\Program Files\EagleBlocker\eagleblocker.exe";
        let stopped = restore_command(&service::Condition::Stopped, exe).unwrap();
        assert!(stopped.contains("start= auto") && stopped.contains("sc.exe start"));
        assert_eq!(restore_command(&service::Condition::Missing, exe).unwrap(), format!(r#""{exe}" --install-service"#));
        assert_eq!(restore_command(&service::Condition::Running, exe), None);
    }
}
