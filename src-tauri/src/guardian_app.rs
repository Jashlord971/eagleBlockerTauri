use std::time::Duration;

use serde_json::{json, Value};

use crate::account::{self, Account};
use crate::guardian::{Function, Server};
use crate::service::{self, ServiceError};

const GOOGLE: &str = "google";
const NOT_ELIGIBLE: &str = "Sign in with Google to use uninstall protection";
const SERVICE_OFF: &str = "The background service is not running. Turn on Protective Service, then try again";
const SERVER_STEPS: [&str; 3] = ["status", "ask", "cancel"];
const SERVICE_STEPS: [&str; 3] = ["setup", "renew", "restore"];
const ANSWER_TRIES: u32 = 20;
const ANSWER_PAUSE: Duration = Duration::from_millis(500);

fn needs_start(state: &service::Condition) -> bool {
    *state != service::Condition::Running
}

fn wait_until_answering(mut answers: impl FnMut() -> bool, tries: u32, pause: Duration) {
    for _ in 0..tries {
        if answers() {
            return;
        }
        std::thread::sleep(pause);
    }
}

fn eligible(account: Option<&Account>) -> bool {
    account.is_some_and(|account| account.method == GOOGLE && account.uid.is_some())
}

fn signed_in_with_google(app_handle: &tauri::AppHandle) -> Result<bool, String> {
    let paths = account::paths(app_handle)?;
    Ok(eligible(account::load(&crate::RealMachine, &paths.account).as_ref()))
}

fn token(app_handle: &tauri::AppHandle) -> Result<String, String> {
    if !signed_in_with_google(app_handle)? {
        return Err(NOT_ELIGIBLE.to_string());
    }
    crate::accountability::with_cloud(app_handle, |_, me, _| Ok(me.token.clone()))
}

fn service_reply(sent: Result<Value, ServiceError>) -> Result<Value, String> {
    let reply = sent.map_err(|_| SERVICE_OFF.to_string())?;
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(reply);
    }
    match reply.get("error").and_then(Value::as_str) {
        Some("unknown file") | None => Err(SERVICE_OFF.to_string()),
        Some(error) => Err(error.to_string()),
    }
}

fn server_request(step: &str, method: Option<&str>) -> Result<Value, String> {
    if !SERVER_STEPS.contains(&step) {
        return Err("That is not a step of uninstall protection".to_string());
    }
    Ok(json!({ "action": step, "method": method }))
}

fn service_request(step: &str, token: &str) -> Result<Value, String> {
    if !SERVICE_STEPS.contains(&step) && step != "status" {
        return Err("That is not a step of uninstall protection".to_string());
    }
    Ok(json!({ "op": format!("{}{step}", crate::guardian::PREFIX), "token": token }))
}

fn ask_service(step: &str, token: &str) -> Result<Value, String> {
    service_reply(service::request_at(service::PIPE_NAME, &service_request(step, token)?))
}

async fn in_background<T: Send + 'static>(work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())?
}

fn switched_on(computer: Result<Value, String>) -> bool {
    computer.is_ok_and(|found| found["locked"].as_bool() == Some(true) && found["admin"].as_bool() == Some(false))
}

#[tauri::command]
pub async fn guardian_switch(app_handle: tauri::AppHandle) -> Result<Option<bool>, String> {
    if !signed_in_with_google(&app_handle)? {
        return Ok(None);
    }
    in_background(|| Ok(Some(switched_on(ask_service("status", ""))))).await
}

fn computer_status(asked: Result<Value, String>) -> Value {
    match asked {
        Ok(found) => found,
        Err(problem) => json!({ "serviceOff": problem == SERVICE_OFF, "problem": problem }),
    }
}

#[tauri::command]
pub async fn guardian_local(app_handle: tauri::AppHandle) -> Result<Option<Value>, String> {
    if !signed_in_with_google(&app_handle)? {
        return Ok(None);
    }
    in_background(|| Ok(Some(computer_status(ask_service("status", ""))))).await
}

#[tauri::command]
pub async fn guardian_overview(app_handle: tauri::AppHandle) -> Result<Value, String> {
    if !signed_in_with_google(&app_handle)? {
        return Ok(json!({ "eligible": false }));
    }
    in_background(move || {
        let server = Function { id_token: token(&app_handle)? }.call(server_request("status", None)?)?;
        let computer = computer_status(ask_service("status", ""));
        Ok(json!({ "eligible": true, "server": server, "computer": computer }))
    })
    .await
}

#[tauri::command]
pub async fn guardian_server(app_handle: tauri::AppHandle, step: String, method: Option<String>) -> Result<Value, String> {
    let request = server_request(&step, method.as_deref())?;
    in_background(move || Function { id_token: token(&app_handle)? }.call(request)).await
}

#[tauri::command]
pub async fn guardian_computer(app_handle: tauri::AppHandle, step: String) -> Result<Option<u64>, String> {
    if !SERVICE_STEPS.contains(&step.as_str()) {
        return Err("That is not a step of uninstall protection".to_string());
    }
    if !signed_in_with_google(&app_handle)? {
        return Err(NOT_ELIGIBLE.to_string());
    }
    let start = needs_start(&service::state());
    if start {
        crate::protective_service::start_protective_service(app_handle.clone()).await?;
    }
    in_background(move || {
        if start {
            wait_until_answering(|| ask_service("status", "").is_ok(), ANSWER_TRIES, ANSWER_PAUSE);
        }
        ask_service(&step, &token(&app_handle)?).map(|reply| reply["signOutInMs"].as_u64())
    })
    .await
}

#[tauri::command]
pub async fn guardian_reveal(app_handle: tauri::AppHandle) -> Result<Value, String> {
    in_background(move || Function { id_token: token(&app_handle)? }.call(json!({ "action": "release" }))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(method: &str, uid: Option<&str>) -> Account {
        Account { method: method.to_string(), uid: uid.map(str::to_string), email: None }
    }

    #[test]
    fn only_a_google_sign_in_is_offered_protection() {
        assert!(eligible(Some(&account("google", Some("u1")))));
        for other in [Some(account("guest", None)), Some(account("google", None)), Some(account("email", Some("u1"))), None] {
            assert!(!eligible(other.as_ref()));
        }
    }

    #[test]
    fn the_switch_is_on_only_for_a_locked_standard_account() {
        assert!(switched_on(Ok(json!({ "locked": true, "admin": false }))));
        for found in [json!({ "locked": true, "admin": true }), json!({ "locked": false, "admin": false }), json!({})] {
            assert!(!switched_on(Ok(found)));
        }
        assert!(!switched_on(Err(SERVICE_OFF.to_string())));
    }

    #[test]
    fn the_service_is_started_only_when_it_is_not_running() {
        assert!(!needs_start(&service::Condition::Running));
        assert!(needs_start(&service::Condition::Stopped));
        assert!(needs_start(&service::Condition::Missing));
    }

    #[test]
    fn waiting_stops_at_the_first_answer_or_the_last_try() {
        let mut asked = 0;
        wait_until_answering(|| { asked += 1; asked == 3 }, 5, Duration::ZERO);
        assert_eq!(asked, 3);
        asked = 0;
        wait_until_answering(|| { asked += 1; false }, 5, Duration::ZERO);
        assert_eq!(asked, 5);
    }

    #[test]
    fn a_stopped_service_is_told_apart_from_other_problems() {
        assert_eq!(computer_status(Ok(json!({ "admin": true }))), json!({ "admin": true }));
        assert_eq!(computer_status(Err(SERVICE_OFF.to_string()))["serviceOff"], json!(true));
        assert_eq!(computer_status(Err("x".to_string())), json!({ "serviceOff": false, "problem": "x" }));
    }

    #[test]
    fn only_known_steps_are_sent() {
        assert_eq!(service_request("setup", "t"), Ok(json!({ "op": "guardian_setup", "token": "t" })));
        assert_eq!(server_request("ask", Some("delay")), Ok(json!({ "action": "ask", "method": "delay" })));
        for step in ["release", "promote", "stage", "close"] {
            assert!(server_request(step, None).is_err(), "{step}");
            assert!(service_request(step, "t").is_err(), "{step}");
        }
    }

    #[test]
    fn service_answers_become_plain_messages() {
        assert!(service_reply(Ok(json!({ "ok": true }))).is_ok());
        assert_eq!(service_reply(Ok(json!({ "ok": false, "error": "no" }))), Err("no".to_string()));
        assert_eq!(service_reply(Ok(json!({ "ok": false, "error": "unknown file" }))), Err(SERVICE_OFF.to_string()));
        assert_eq!(service_reply(Err(ServiceError::Unreachable("x".to_string()))), Err(SERVICE_OFF.to_string()));
    }
}
