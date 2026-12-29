use std::time::Duration;

use serde_json::{json, Value};

const FUNCTION_URL: &str = "https://us-central1-eagleblocker-for-pc.cloudfunctions.net/requestAccountDeletion";
pub const DELAY_MESSAGE: &str = "Set the time delay to 0 seconds before deleting your account";

pub trait Scheduler {
    fn schedule(&self, id_token: &str) -> Result<u64, String>;
}

pub struct Cloud;

impl Scheduler for Cloud {
    fn schedule(&self, id_token: &str) -> Result<u64, String> {
        let text = ureq::post(FUNCTION_URL)
            .set("Authorization", &format!("Bearer {id_token}"))
            .set("Content-Type", "application/json")
            .timeout(Duration::from_secs(30))
            .send_string(&json!({ "data": {} }).to_string())
            .map_err(|_| "The deletion could not be scheduled. Your account has not been changed".to_string())?
            .into_string()
            .map_err(|e| e.to_string())?;
        deadline_in(&text)
    }
}

pub fn deadline_in(reply: &str) -> Result<u64, String> {
    serde_json::from_str::<Value>(reply)
        .ok()
        .and_then(|value| value.pointer("/result/deleteAt").and_then(Value::as_u64))
        .ok_or_else(|| "The server sent an unreadable reply. Your account has not been changed".to_string())
}

pub fn schedule(scheduler: &dyn Scheduler, delay_ms: u64, id_token: &str) -> Result<u64, String> {
    if delay_ms != 0 {
        return Err(DELAY_MESSAGE.to_string());
    }
    scheduler.schedule(id_token)
}

#[tauri::command]
pub async fn delete_account(app_handle: tauri::AppHandle) -> Result<u64, String> {
    let delay = crate::get_delay_time_out(app_handle.clone())?;
    if delay != 0 {
        return Err(DELAY_MESSAGE.to_string());
    }
    let worker = app_handle.clone();
    let deadline = tauri::async_runtime::spawn_blocking(move || {
        crate::accountability::with_cloud(&worker, |_, me, _| schedule(&Cloud, delay, &me.token))
    })
    .await
    .map_err(|e| e.to_string())??;
    crate::account::log_out(&app_handle);
    Ok(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Fake {
        calls: Cell<u32>,
        reply: Result<u64, String>,
    }

    impl Scheduler for Fake {
        fn schedule(&self, _: &str) -> Result<u64, String> {
            self.calls.set(self.calls.get() + 1);
            self.reply.clone()
        }
    }

    fn fake(reply: Result<u64, String>) -> Fake {
        Fake { calls: Cell::new(0), reply }
    }

    #[test]
    fn a_delay_above_zero_is_refused_before_anything_is_sent() {
        let scheduler = fake(Ok(5));
        for delay in [1, 7_000, 180_000, 86_400_000] {
            assert_eq!(schedule(&scheduler, delay, "t"), Err(DELAY_MESSAGE.to_string()));
        }
        assert_eq!(scheduler.calls.get(), 0);
    }

    #[test]
    fn a_zero_delay_schedules_and_returns_the_server_date() {
        let scheduler = fake(Ok(1_234_567));
        assert_eq!(schedule(&scheduler, 0, "t"), Ok(1_234_567));
        assert_eq!(scheduler.calls.get(), 1);
    }

    #[test]
    fn a_server_failure_is_passed_on() {
        let scheduler = fake(Err("down".to_string()));
        assert_eq!(schedule(&scheduler, 0, "t"), Err("down".to_string()));
    }

    #[test]
    fn the_server_reply_is_read_for_its_date() {
        assert_eq!(deadline_in(r#"{"result":{"requestedAt":1,"deleteAt":1296001}}"#), Ok(1_296_001));
    }

    #[test]
    fn replies_without_a_date_are_errors() {
        assert!(deadline_in("").is_err());
        assert!(deadline_in("{}").is_err());
        assert!(deadline_in(r#"{"result":{"deleteAt":"soon"}}"#).is_err());
        assert!(deadline_in(r#"{"error":{"message":"no"}}"#).is_err());
    }
}
