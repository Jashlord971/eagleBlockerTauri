use std::io::ErrorKind;
use std::path::Path;

use serde_json::{Map, Value};
use windows::core::PCWSTR;
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSSendMessageW, WTS_CURRENT_SERVER_HANDLE};
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK, MESSAGEBOX_RESULT};

use crate::{service, SERVICE_KEY, WATCHDOG_KEY};

pub const SETTING_ID: &str = "uninstallPermit";
pub const ALLOWED_UNTIL_KEY: &str = "uninstallAllowedUntil";
pub const WINDOW_MS: u64 = 15 * 60 * 1000;

const UNREADABLE: &str = "the saved settings could not be read";
const NOT_ALLOWED: &str = "ask to uninstall from the Eagle Blocker dashboard first";

pub fn may_uninstall(saved: Option<&str>, now: u64) -> Result<(), String> {
    let Some(saved) = saved else {
        return Ok(());
    };
    let preferences: Map<String, Value> = serde_json::from_str(saved).map_err(|_| UNREADABLE.to_string())?;
    let on = |key: &str| preferences.get(key).and_then(Value::as_bool).unwrap_or(false);
    let unprotected = !(on(SERVICE_KEY) || on(WATCHDOG_KEY));
    if unprotected || crate::signed_out(&preferences) || service::delay_of(Some(&preferences)) == 0 {
        return Ok(());
    }
    match preferences.get(ALLOWED_UNTIL_KEY).and_then(Value::as_u64) {
        Some(until) if until > now && until - now <= WINDOW_MS => Ok(()),
        _ => Err(NOT_ALLOWED.to_string()),
    }
}

fn read_saved(folder: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(folder.join("savedPreferences.json")) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(UNREADABLE.to_string()),
    }
}

const NOTICE_TITLE: &str = "Eagle Blocker was not uninstalled";
const HOW_TO: &str = "Eagle Blocker is protected.\n\nTo remove it, open Eagle Blocker, go to Dashboard, choose Uninstall, and run the uninstaller again when the countdown ends.";

fn explain(outcome: &Result<(), String>, tell: impl Fn(&str, &str)) {
    match outcome {
        Ok(()) => {}
        Err(problem) if problem == NOT_ALLOWED => tell(NOTICE_TITLE, HOW_TO),
        Err(problem) => tell(NOTICE_TITLE, &format!("Eagle Blocker could not be removed because {problem}.")),
    }
}

fn show_on_desktop(title: &str, text: &str) {
    let mut title: Vec<u16> = title.encode_utf16().collect();
    let mut text: Vec<u16> = text.encode_utf16().collect();
    let mut answer = MESSAGEBOX_RESULT::default();
    let shown = unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            WTSGetActiveConsoleSessionId(),
            PCWSTR(title.as_mut_ptr()),
            (title.len() * 2) as u32,
            PCWSTR(text.as_mut_ptr()),
            (text.len() * 2) as u32,
            MB_OK | MB_ICONWARNING,
            0,
            &mut answer,
            false,
        )
    };
    if let Err(e) = shown {
        eprintln!("uninstall notice: {e}");
    }
}

pub fn check() -> Result<(), String> {
    let outcome = read_saved(Path::new(service::TRUSTED_DIR))
        .and_then(|saved| may_uninstall(saved.as_deref(), crate::accountability::now_ms()));
    explain(&outcome, show_on_desktop);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 10_000_000;

    fn check_with(preferences: Value) -> Result<(), String> {
        may_uninstall(Some(&preferences.to_string()), NOW)
    }

    #[test]
    fn a_protected_pc_needs_a_window_that_is_still_open() {
        for protection in [SERVICE_KEY, WATCHDOG_KEY] {
            assert!(check_with(json!({ protection: true })).is_err());
            let until = |time: u64| check_with(json!({ protection: true, ALLOWED_UNTIL_KEY: time }));
            assert!(until(NOW + 1).is_ok());
            assert!(until(NOW + WINDOW_MS).is_ok());
            assert!(until(NOW).is_err());
            assert!(until(NOW + WINDOW_MS + 1).is_err());
        }
    }

    #[test]
    fn nothing_stands_in_the_way_when_nothing_is_protected() {
        assert!(may_uninstall(None, NOW).is_ok());
        assert!(check_with(json!({})).is_ok());
        assert!(check_with(json!({ SERVICE_KEY: true, "delayTimeOut": 0 })).is_ok());
        assert!(check_with(json!({ SERVICE_KEY: true, "signedOut": true })).is_ok());
    }

    #[test]
    fn settings_that_cannot_be_read_refuse_the_uninstall() {
        assert_eq!(may_uninstall(Some("not json"), NOW), Err(UNREADABLE.to_string()));
        assert_eq!(read_saved(Path::new(r"Z:\no\such\folder")), Ok(None));
    }

    #[test]
    fn the_installer_stops_when_the_check_fails_and_skips_it_for_updates() {
        let installer = include_str!("../installer/forget_settings.wxs");
        let action = installer.lines().find(|line| line.contains(r#"Id="CheckEagleUninstall""#)).unwrap();
        assert!(action.contains(r#"ExeCommand="--check-uninstall""#));
        assert!(action.contains(r#"Return="check""#));
        assert!(installer.contains(
            r#"<Custom Action="CheckEagleUninstall" After="RemoveExistingProducts">(REMOVE="ALL") AND NOT UPGRADINGPRODUCTCODE</Custom>"#
        ));
    }

    #[test]
    fn the_service_cannot_be_restarted_while_it_is_being_removed() {
        let installer = include_str!("../installer/forget_settings.wxs");
        let action = installer.lines().find(|line| line.contains(r#"Id="RemoveEagleService""#)).unwrap();
        let at = |step: &str| action.find(step).unwrap_or_else(|| panic!("{step}"));
        assert!(at("sc config EagleBlockerService start= disabled") < at("sc stop EagleBlockerService"));
        assert!(at("sc stop EagleBlockerService") < at("taskkill /F /IM eagleblocker.exe"));
        assert!(at("taskkill /F /IM eagleblocker.exe") < at("sc delete EagleBlockerService"));
    }

    #[test]
    fn an_update_closes_the_open_app_before_replacing_its_files() {
        let installer = include_str!("../installer/forget_settings.wxs");
        let action = installer.lines().find(|line| line.contains(r#"Id="CloseEagleApp""#)).unwrap();
        assert!(action.contains("taskkill /F /FI &quot;SESSION ne 0&quot; /IM eagleblocker.exe"));
        assert!(action.contains(r#"Execute="deferred" Impersonate="no" Return="ignore""#));
        assert!(installer.contains(r#"<Custom Action="CloseEagleApp" After="StopEagleService">NOT (REMOVE="ALL")</Custom>"#));
    }

    #[test]
    fn a_cancelled_update_starts_the_service_and_app_again() {
        let installer = include_str!("../installer/forget_settings.wxs");
        let action = installer.lines().find(|line| line.contains(r#"Id="RestartEagleService""#)).unwrap();
        assert!(action.contains(r#"Execute="rollback" Impersonate="no" Return="ignore""#));
        assert!(action.contains("start &quot;&quot; /b"));
        assert!(action.contains("for /L %i in (1,1,60)"));
        let at = |step: &str| action.find(step).unwrap_or_else(|| panic!("{step}"));
        assert!(at("sc start EagleBlockerService") < at("schtasks /Run /TN &quot;Eagle Recurring Start&quot;"));
        assert!(installer.contains(r#"<Custom Action="RestartEagleService" Before="StopEagleService">NOT (REMOVE="ALL")</Custom>"#));
    }

    #[test]
    fn a_refused_uninstall_says_how_to_ask_and_an_allowed_one_says_nothing() {
        let told = std::cell::RefCell::new(Vec::new());
        let tell = |title: &str, text: &str| told.borrow_mut().push((title.to_string(), text.to_string()));
        explain(&Ok(()), tell);
        assert!(told.borrow().is_empty());
        explain(&Err(NOT_ALLOWED.to_string()), tell);
        explain(&Err(UNREADABLE.to_string()), tell);
        let told = told.borrow();
        assert_eq!(told[0], (NOTICE_TITLE.to_string(), HOW_TO.to_string()));
        assert!(told[1].1.contains(UNREADABLE));
    }

    #[test]
    fn no_step_is_placed_before_the_old_version_is_removed() {
        let installer = include_str!("../installer/forget_settings.wxs");
        assert!(!installer.contains(r#"After="InstallInitialize""#));
        assert!(!installer.contains(r#"Before="RemoveExistingProducts""#));
    }
}
