use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::accountability::Change;

pub const PARTNER: &str = "partner";
pub const DELAY: &str = "delay";
pub const LOGOUT: &str = "logout";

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
    json!({ "pendingChanges": pending })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_changes_are_reported_for_both_kinds_of_approval() {
        let preferences = json!({
            "timerInfo": { "logout": { "startTimeStamp": 1000, "delayTimeOutAtTimeOfChange": 500, "targetTimeout": null } }
        });
        let asked = BTreeMap::from([("n1".to_string(), Change { setting_id: "enforceSafeSearch".to_string(), target: None })]);

        let report = report(preferences.as_object().unwrap(), &asked);

        assert_eq!(
            report,
            json!({ "pendingChanges": [
                { "settingId": "logout", "waitingFor": "delay", "startedAt": 1000, "endsAt": 1500, "target": null },
                { "settingId": "enforceSafeSearch", "waitingFor": "partner", "target": null }
            ] })
        );
    }
}
