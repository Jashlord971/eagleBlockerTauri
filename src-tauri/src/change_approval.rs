use serde_json::{Map, Value};

pub const KEY: &str = "changeApproval";
pub const ASK: &str = "ask";
pub const DELAY: &str = "delay";
pub const PARTNER: &str = "partner";

const CHOICES: [&str; 3] = [ASK, DELAY, PARTNER];

pub fn choice_in(prefs: &Map<String, Value>) -> &'static str {
    prefs
        .get(KEY)
        .and_then(Value::as_str)
        .and_then(|text| CHOICES.into_iter().find(|choice| *choice == text))
        .unwrap_or(ASK)
}

pub fn choice_of(code: u64) -> Option<&'static str> {
    CHOICES.get(usize::try_from(code).ok()?).copied()
}

pub fn may_set(current: &str, target: &str, can_use_partner: bool) -> Result<&'static str, String> {
    let target = CHOICES
        .into_iter()
        .find(|choice| *choice == target)
        .ok_or("that is not a way of approving changes")?;
    if target == PARTNER && !can_use_partner {
        return Err("Sign in with Google to use your accountability partner.".to_string());
    }
    if current == PARTNER && target != PARTNER {
        return Err("Moving away from your accountability partner needs the delay or your partner's approval.".to_string());
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn prefs(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn nothing_saved_means_ask_every_time() {
        assert_eq!(choice_in(&prefs(json!({}))), ASK);
        assert_eq!(choice_in(&prefs(json!({ "changeApproval": null }))), ASK);
    }

    #[test]
    fn a_saved_choice_is_read_back() {
        assert_eq!(choice_in(&prefs(json!({ "changeApproval": "delay" }))), DELAY);
        assert_eq!(choice_in(&prefs(json!({ "changeApproval": "partner" }))), PARTNER);
    }

    #[test]
    fn anything_unrecognised_counts_as_ask() {
        assert_eq!(choice_in(&prefs(json!({ "changeApproval": "whenever" }))), ASK);
        assert_eq!(choice_in(&prefs(json!({ "changeApproval": 1 }))), ASK);
    }

    #[test]
    fn codes_map_to_the_three_choices() {
        assert_eq!(choice_of(0), Some(ASK));
        assert_eq!(choice_of(1), Some(DELAY));
        assert_eq!(choice_of(2), Some(PARTNER));
        assert_eq!(choice_of(3), None);
        assert_eq!(choice_of(u64::MAX), None);
    }

    #[test]
    fn ask_and_delay_can_be_swapped_freely() {
        assert_eq!(may_set(ASK, DELAY, false), Ok(DELAY));
        assert_eq!(may_set(DELAY, ASK, false), Ok(ASK));
        assert_eq!(may_set(ASK, ASK, false), Ok(ASK));
    }

    #[test]
    fn the_partner_choice_needs_a_signed_in_account() {
        assert_eq!(may_set(ASK, PARTNER, true), Ok(PARTNER));
        assert_eq!(may_set(DELAY, PARTNER, true), Ok(PARTNER));
        assert!(may_set(ASK, PARTNER, false).is_err());
    }

    #[test]
    fn leaving_the_partner_choice_is_refused_here() {
        assert!(may_set(PARTNER, ASK, true).is_err());
        assert!(may_set(PARTNER, DELAY, true).is_err());
        assert_eq!(may_set(PARTNER, PARTNER, true), Ok(PARTNER));
    }

    #[test]
    fn an_unknown_choice_is_refused() {
        assert!(may_set(ASK, "whenever", true).is_err());
        assert!(may_set(ASK, "", true).is_err());
    }
}
