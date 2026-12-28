use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::accountability::Change;

pub const MODE_KEY: &str = "approvalMode";
pub const ACCOUNT_KEY: &str = "approvalAccount";
pub const UNLOCKED_KEY: &str = "approvalUnlocked";
pub const PARTNER: &str = "partner";
pub const DELAY: &str = "delay";
pub const LOGOUT: &str = "logout";

fn text<'a>(preferences: &'a Map<String, Value>, key: &str) -> &'a str {
    preferences.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn partner_mode(preferences: &Map<String, Value>) -> bool {
    text(preferences, MODE_KEY) == PARTNER
}

pub fn timer_allowed(preferences: &Map<String, Value>) -> Result<(), String> {
    if partner_mode(preferences) {
        return Err("Your accountability partner approves changes. Use \"Ask my partner\"".to_string());
    }
    Ok(())
}

pub fn answers_to(preferences: &Map<String, Value>, uid: &str) -> bool {
    !partner_mode(preferences) || text(preferences, ACCOUNT_KEY) == uid
}

pub fn lost_partner(preferences: &Map<String, Value>, uid: &str, has_partner: bool) -> bool {
    partner_mode(preferences) && text(preferences, ACCOUNT_KEY) == uid && !has_partner
}

pub fn delay_mode_steps() -> [(&'static str, Value); 3] {
    [(UNLOCKED_KEY, json!(true)), (MODE_KEY, json!(DELAY)), (UNLOCKED_KEY, json!(false))]
}

pub fn report(preferences: &Map<String, Value>, asked: &BTreeMap<String, Change>) -> Value {
    let timers = preferences.get("timerInfo").and_then(Value::as_object);
    let mut pending: Vec<Value> = timers
        .into_iter()
        .flatten()
        .map(|(setting_id, timer)| {
            let number = |key: &str| timer.get(key).and_then(Value::as_u64);
            let started = number("startTimeStamp").unwrap_or(0);
            json!({
                "settingId": setting_id,
                "waitingFor": DELAY,
                "startedAt": started,
                "endsAt": started.saturating_add(number(crate::DELAY_TIMEOUT_KEY).unwrap_or(0)),
                "target": number("targetTimeout")
            })
        })
        .collect();
    pending.extend(asked.values().map(|change| {
        json!({ "settingId": change.setting_id, "waitingFor": PARTNER, "target": change.target })
    }));
    let mode = if partner_mode(preferences) { PARTNER } else { DELAY };
    json!({ "pendingChanges": pending, "settings/approvalMode": mode })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preferences(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn partner_approval_replaces_the_timer() {
        assert!(timer_allowed(&Map::new()).is_ok());
        assert!(timer_allowed(&preferences(json!({ "approvalMode": "delay" }))).is_ok());
        assert!(timer_allowed(&preferences(json!({ "approvalMode": "partner" }))).is_err());
    }

    #[test]
    fn only_the_account_that_chose_partner_approval_can_approve() {
        let chosen = preferences(json!({ "approvalMode": "partner", "approvalAccount": "sam" }));
        assert!(answers_to(&chosen, "sam"));
        assert!(!answers_to(&chosen, "second-account"));
        assert!(answers_to(&Map::new(), "anyone"));
    }

    #[test]
    fn the_delay_returns_only_when_that_account_has_no_partner() {
        let chosen = preferences(json!({ "approvalMode": "partner", "approvalAccount": "sam" }));
        assert!(lost_partner(&chosen, "sam", false));
        assert!(!lost_partner(&chosen, "sam", true));
        assert!(!lost_partner(&chosen, "second-account", false));
        assert!(!lost_partner(&Map::new(), "sam", false));
    }

    #[test]
    fn waiting_changes_are_reported_for_both_kinds_of_approval() {
        let preferences = preferences(json!({
            "timerInfo": { "logout": { "startTimeStamp": 1000, "delayTimeOutAtTimeOfChange": 500, "targetTimeout": null } }
        }));
        let asked = BTreeMap::from([("n1".to_string(), Change { setting_id: "enforceSafeSearch".to_string(), target: None })]);

        let report = report(&preferences, &asked);

        assert_eq!(report["settings/approvalMode"], json!("delay"));
        assert_eq!(
            report["pendingChanges"],
            json!([
                { "settingId": "logout", "waitingFor": "delay", "startedAt": 1000, "endsAt": 1500, "target": null },
                { "settingId": "enforceSafeSearch", "waitingFor": "partner", "target": null }
            ])
        );
    }
}
