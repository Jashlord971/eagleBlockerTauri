use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const URL: &str = "https://us-central1-eagleblocker-for-pc.cloudfunctions.net/accountRelease";
const STEPS: [&str; 3] = ["status", "ask", "cancel"];
const SIGN_IN_AGAIN: &str = "Press Continue with Google first";

#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub id_token: String,
    pub device_id: String,
}

static REFUSED: Mutex<Option<Refused>> = Mutex::new(None);

fn keep(refused: Option<Refused>) {
    if let Ok(mut slot) = REFUSED.lock() {
        *slot = refused;
    }
}

fn request(step: &str, method: Option<&str>, device_id: &str) -> Value {
    json!({ "action": step, "method": method, "deviceId": device_id })
}

fn claim(
    holder: &Value,
    refused: Refused,
    call: impl Fn(&str, Value) -> Result<Value, String>,
) -> (Option<Refused>, Option<String>) {
    if holder.as_str().is_none_or(|holder| holder == refused.device_id) {
        return (None, None);
    }
    match call(&refused.id_token, request("claim", None, &refused.device_id)) {
        Ok(reply) if reply.get("freed").and_then(Value::as_bool) == Some(true) => (None, None),
        Ok(_) => (Some(refused), None),
        Err(problem) => (Some(refused), Some(problem)),
    }
}

pub fn explained(refusal: String, problem: Option<&str>) -> String {
    match problem {
        Some(problem) => format!("{refusal}. Freeing it could not be checked: {problem}"),
        None => refusal,
    }
}

fn call(id_token: &str, data: Value) -> Result<Value, String> {
    crate::guardian::call_function(URL, id_token, data)
}

pub fn before_sign_in(holder: &Value, id_token: &str, device_id: &str) -> Option<String> {
    let refused = Refused { id_token: id_token.to_string(), device_id: device_id.to_string() };
    let (still_refused, problem) = claim(holder, refused, call);
    keep(still_refused);
    problem
}

pub fn forget() {
    keep(None);
}

const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

struct Sent {
    uid: String,
    ms: u64,
    at: Instant,
    accepted: bool,
}

static SENT: Mutex<Option<Sent>> = Mutex::new(None);

fn due(last: Option<&Sent>, uid: &str, ms: u64, now: Instant) -> bool {
    match last {
        Some(sent) if sent.uid == uid && sent.ms == ms => !sent.accepted && now.duration_since(sent.at) >= RETRY_AFTER,
        _ => true,
    }
}

pub fn report_delay(uid: &str, id_token: &str, device_id: &str, ms: u64) {
    let Ok(mut last) = SENT.lock() else {
        return;
    };
    if !due(last.as_ref(), uid, ms, Instant::now()) {
        return;
    }
    let sent = call(id_token, json!({ "action": "delay", "ms": ms, "deviceId": device_id }));
    if let Err(problem) = &sent {
        eprintln!("delay report: {problem}");
    }
    *last = Some(Sent { uid: uid.to_string(), ms, at: Instant::now(), accepted: sent.is_ok() });
}

#[tauri::command]
pub async fn account_release(step: String, method: Option<String>) -> Result<Value, String> {
    if !STEPS.contains(&step.as_str()) {
        return Err("That is not a step of freeing an account".to_string());
    }
    let refused = REFUSED.lock().ok().and_then(|slot| slot.clone()).ok_or(SIGN_IN_AGAIN)?;
    tauri::async_runtime::spawn_blocking(move || {
        call(&refused.id_token, request(&step, method.as_deref(), &refused.device_id))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Refused {
        Refused { id_token: "t".to_string(), device_id: "new".to_string() }
    }

    #[test]
    fn the_delay_is_reported_when_it_changes_and_retried_at_most_hourly() {
        let start = Instant::now();
        let sent = |accepted| Sent { uid: "u1".to_string(), ms: 5, at: start, accepted };
        assert!(due(None, "u1", 5, start));
        assert!(!due(Some(&sent(true)), "u1", 5, start + RETRY_AFTER));
        assert!(due(Some(&sent(true)), "u1", 6, start));
        assert!(due(Some(&sent(true)), "u2", 5, start));
        assert!(!due(Some(&sent(false)), "u1", 5, start + Duration::from_secs(60)));
        assert!(due(Some(&sent(false)), "u1", 5, start + RETRY_AFTER));
    }

    #[test]
    fn nothing_is_asked_when_no_other_pc_holds_the_account() {
        let never = |_: &str, _: Value| -> Result<Value, String> { panic!("should not be called") };
        assert_eq!(claim(&Value::Null, me(), never), (None, None));
        assert_eq!(claim(&json!("new"), me(), never), (None, None));
    }

    #[test]
    fn a_held_account_stays_refused_until_the_server_frees_it() {
        let freed = |token: &str, data: Value| {
            assert_eq!(token, "t");
            assert_eq!(data["action"], "claim");
            assert_eq!(data["deviceId"], "new");
            Ok(json!({ "freed": true }))
        };
        assert_eq!(claim(&json!("old"), me(), freed), (None, None));
        let waiting = |_: &str, _: Value| Ok(json!({ "freed": false }));
        assert_eq!(claim(&json!("old"), me(), waiting), (Some(me()), None));
        let offline = |_: &str, _: Value| Err("offline".to_string());
        assert_eq!(claim(&json!("old"), me(), offline), (Some(me()), Some("offline".to_string())));
    }

    #[test]
    fn a_refused_sign_in_says_why_freeing_could_not_be_checked() {
        assert_eq!(explained("In use".to_string(), None), "In use");
        assert_eq!(explained("In use".to_string(), Some("offline")), "In use. Freeing it could not be checked: offline");
    }
}
