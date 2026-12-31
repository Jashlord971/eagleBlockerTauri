use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{json, Value};

use crate::account::Files;
use crate::trusted_clock::{self, Mark};

pub const CODES: &str = "serviceCodes";
const GRANT_FILE: &str = "serviceOverride.json";
const ATTEMPTS_FILE: &str = "serviceOverrideAttempts.json";
const LASTS_MS: u64 = 3 * 24 * 60 * 60 * 1000;
const DECLINED_EXIT: i32 = 1223;

static RESTORE_FAILED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq)]
pub enum Restore {
    Restored,
    Declined,
    Failed,
}

pub fn outcome(exit: Option<i32>, running_after: bool) -> Restore {
    if running_after {
        Restore::Restored
    } else if exit == Some(DECLINED_EXIT) {
        Restore::Declined
    } else {
        Restore::Failed
    }
}

pub fn restore_script(command: &str) -> String {
    format!(
        "try {{ $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/C','{}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop }} catch {{ exit {DECLINED_EXIT} }}; exit $p.ExitCode",
        command.replace('\'', "''")
    )
}

pub fn note(restore: &Restore) {
    match restore {
        Restore::Restored => RESTORE_FAILED.store(false, Ordering::SeqCst),
        Restore::Failed => RESTORE_FAILED.store(true, Ordering::SeqCst),
        Restore::Declined => {}
    }
}

pub fn grant(files: &dyn Files, path: &PathBuf, now: Mark) -> Result<(), String> {
    let start = trusted_clock::start_at(now, 0);
    let entry = json!({ trusted_clock::START_KEY: start.wall_ms, trusted_clock::TICKS_KEY: start.ticks_ms });
    files.write(path, &entry.to_string())
}

pub fn excused(files: &dyn Files, path: &PathBuf, now: Mark) -> bool {
    let start = files
        .read(path)
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|entry| entry.as_object().and_then(trusted_clock::start_of));
    let Some(start) = start else { return false };
    let since_boot = start.ticks_ms.and_then(|ticks| now.ticks_ms.checked_sub(ticks)).unwrap_or(0);
    now.wall_ms >= start.wall_ms && (now.wall_ms - start.wall_ms).max(since_boot) < LASTS_MS
}

pub fn end(files: &dyn Files, path: &PathBuf) {
    RESTORE_FAILED.store(false, Ordering::SeqCst);
    if files.read(path).is_some_and(|text| !text.is_empty()) {
        if let Err(e) = files.write(path, "") {
            eprintln!("could not end the service override: {}", e);
        }
    }
}

pub fn grant_path(app_handle: &tauri::AppHandle) -> Result<PathBuf, String> {
    crate::get_app_file_path(app_handle, GRANT_FILE)
}

fn overlay_only(window: &tauri::Window) -> Result<(), String> {
    if crate::is_overlay_label(window.label()) {
        Ok(())
    } else {
        Err("only the overlay can do that".to_string())
    }
}

#[tauri::command]
pub fn service_override_info(window: tauri::Window, app_handle: tauri::AppHandle) -> Result<Value, String> {
    overlay_only(&window)?;
    let email = crate::account::get_account(app_handle)?.and_then(|account| account.email);
    Ok(json!({ "available": RESTORE_FAILED.load(Ordering::SeqCst), "email": email }))
}

#[tauri::command]
pub async fn use_service_override(window: tauri::Window, code: String, app_handle: tauri::AppHandle) -> Result<(), String> {
    overlay_only(&window)?;
    if !RESTORE_FAILED.load(Ordering::SeqCst) {
        return Err("Try restoring the service first.".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let attempts = crate::get_app_file_path(&app_handle, ATTEMPTS_FILE)?;
        let granted = grant_path(&app_handle)?;
        crate::accountability::with_cloud(&app_handle, |database, me, _| {
            crate::override_code::redeem_from(
                CODES,
                database,
                &crate::RealMachine,
                &attempts,
                &me.uid,
                &me.token,
                &code,
                crate::accountability::now_ms(),
                || grant(&crate::RealMachine, &granted, crate::clock_now()),
            )
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeFiles(RefCell<HashMap<PathBuf, String>>);

    impl Files for FakeFiles {
        fn read(&self, path: &PathBuf) -> Option<String> {
            self.0.borrow().get(path).cloned()
        }
        fn write(&self, path: &PathBuf, content: &str) -> Result<(), String> {
            self.0.borrow_mut().insert(path.clone(), content.to_string());
            Ok(())
        }
    }

    const START: Mark = Mark { wall_ms: 1_800_000_000_000, ticks_ms: 1_000_000 };

    fn later(wall: i64, ticks: i64) -> Mark {
        Mark { wall_ms: (START.wall_ms as i64 + wall) as u64, ticks_ms: (START.ticks_ms as i64 + ticks) as u64 }
    }

    #[test]
    fn a_code_hides_the_overlay_for_three_days() {
        let (files, path) = (FakeFiles::default(), PathBuf::from("grant"));
        assert!(!excused(&files, &path, START));
        grant(&files, &path, START).unwrap();
        let almost = LASTS_MS as i64 - 1;
        assert!(excused(&files, &path, START));
        assert!(excused(&files, &path, later(almost, almost)));
        assert!(!excused(&files, &path, later(LASTS_MS as i64, 0)));
        assert!(!excused(&files, &path, later(0, LASTS_MS as i64)));
        assert!(!excused(&files, &path, later(-1, 0)));
    }

    #[test]
    fn restoring_the_service_ends_it_early() {
        let (files, path) = (FakeFiles::default(), PathBuf::from("grant"));
        grant(&files, &path, START).unwrap();
        end(&files, &path);
        assert!(!excused(&files, &path, START));
    }

    #[test]
    fn a_refused_or_mistyped_admin_password_does_not_open_the_code_box() {
        assert_eq!(outcome(Some(DECLINED_EXIT), false), Restore::Declined);
        assert_eq!(outcome(Some(1), false), Restore::Failed);
        assert_eq!(outcome(Some(0), false), Restore::Failed);
        assert_eq!(outcome(Some(1), true), Restore::Restored);
        RESTORE_FAILED.store(false, Ordering::SeqCst);
        note(&Restore::Declined);
        assert!(!RESTORE_FAILED.load(Ordering::SeqCst));
        note(&Restore::Failed);
        note(&Restore::Declined);
        assert!(RESTORE_FAILED.load(Ordering::SeqCst));
        note(&Restore::Restored);
        assert!(!RESTORE_FAILED.load(Ordering::SeqCst));
    }

    #[test]
    fn a_prompt_that_never_ran_is_reported_as_declined() {
        let script = restore_script("echo 'hi'");
        assert!(script.contains("-Verb RunAs"));
        assert!(script.contains("catch { exit 1223 }"));
        assert!(script.contains("'/C','echo ''hi'''"));
    }

    #[test]
    fn the_account_holder_cannot_give_themselves_a_service_code() {
        let rules: Value = serde_json::from_str(include_str!("../../firebase/database.rules.json")).unwrap();
        let codes = &rules["rules"][CODES]["$uid"];
        assert_eq!(codes[".write"], json!("auth != null && auth.uid === $uid && !newData.exists()"));
        assert!(rules["rules"][CODES].get(".write").is_none());
    }
}
