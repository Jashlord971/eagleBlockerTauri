use serde_json::{Map, Value};

pub const KEY: &str = "overlayTimeout";
pub const UNLOCKED_KEY: &str = "overlayUnlocked";
pub const OPTIONS: [u64; 5] = [0, 7_000, 30_000, 60_000, 300_000];
pub const DEFAULT_MS: u64 = 7_000;

pub fn timeout_from(prefs: &Map<String, Value>) -> u64 {
    prefs
        .get(KEY)
        .and_then(|value| value.as_u64().or_else(|| value.as_str().and_then(|text| text.trim().parse().ok())))
        .filter(|ms| OPTIONS.contains(ms))
        .unwrap_or(DEFAULT_MS)
}

pub fn option_of(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
        .filter(|ms| OPTIONS.contains(ms))
}

pub fn may_raise(current: u64, value: &Value) -> bool {
    option_of(value).is_some_and(|ms| ms >= current)
}

pub fn change_steps(target: Value) -> [(&'static str, Value); 3] {
    [(UNLOCKED_KEY, Value::Bool(true)), (KEY, target), (UNLOCKED_KEY, Value::Bool(false))]
}

pub fn shortened_without_unlock(old: &Map<String, Value>, new: &Map<String, Value>) -> bool {
    let unlocked = old.get(UNLOCKED_KEY).and_then(Value::as_bool).unwrap_or(false);
    timeout_from(new) < timeout_from(old) && !unlocked
}

struct Shown {
    url: String,
    opened_at: u64,
    timeout: u64,
}

#[derive(Default)]
pub struct Clock {
    shown: Option<Shown>,
}

impl Clock {
    pub fn opened(&mut self, url: &str, now: u64, timeout: u64) {
        let same = self.shown.as_ref().map(|shown| shown.url == url).unwrap_or(false);
        if !same {
            self.shown = Some(Shown { url: url.to_string(), opened_at: now, timeout });
        }
    }

    pub fn closed(&mut self) {
        self.shown = None;
    }

    pub fn wait_left(&self, now: u64) -> Option<u64> {
        self.shown
            .as_ref()
            .map(|shown| shown.timeout.saturating_sub(now.saturating_sub(shown.opened_at)))
    }

    pub fn check(&self, now: u64) -> Result<(), String> {
        match self.wait_left(now) {
            None => Err("there is no overlay open".to_string()),
            Some(0) => Ok(()),
            Some(left) => Err(format!("wait {} more second(s) before using this button", left.div_ceil(1000))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn prefs(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_missing_or_invalid_timeout_means_seven_seconds() {
        assert_eq!(timeout_from(&Map::new()), 7_000);
        for bad in [json!(null), json!("soon"), json!(-1), json!(1.5), json!(8_000), json!(true), json!([7000]), json!(300_001)] {
            assert_eq!(timeout_from(&prefs(json!({ KEY: bad }))), 7_000, "{bad}");
        }
    }

    #[test]
    fn only_the_five_options_are_accepted_as_numbers_or_numeric_text() {
        for ms in OPTIONS {
            assert_eq!(timeout_from(&prefs(json!({ KEY: ms }))), ms);
            assert_eq!(timeout_from(&prefs(json!({ KEY: ms.to_string() }))), ms);
        }
        assert_eq!(timeout_from(&prefs(json!({ KEY: " 30000 " }))), 30_000);
        assert_eq!(timeout_from(&prefs(json!({ KEY: 0 }))), 0);
    }

    #[test]
    fn only_a_listed_value_is_a_valid_option() {
        assert_eq!(option_of(&json!(30_000)), Some(30_000));
        assert_eq!(option_of(&json!("60000")), Some(60_000));
        assert_eq!(option_of(&json!(0)), Some(0));
        for bad in [json!(null), json!(1), json!(8_000), json!(-7000), json!("soon"), json!(true), json!(7000.5)] {
            assert_eq!(option_of(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_app_can_only_save_an_equal_or_longer_timeout_straight_away() {
        assert!(may_raise(7_000, &json!(30_000)));
        assert!(may_raise(7_000, &json!(7_000)));
        assert!(may_raise(0, &json!(0)));
        assert!(!may_raise(30_000, &json!(7_000)));
        assert!(!may_raise(7_000, &json!(0)));
        assert!(!may_raise(7_000, &json!(9_999_999)));
        assert!(!may_raise(7_000, &json!("soon")));
    }

    #[test]
    fn the_service_refuses_a_shorter_timeout_until_the_countdown_unlocks_it() {
        let with = |ms: Value, unlocked: bool| prefs(json!({ KEY: ms, UNLOCKED_KEY: unlocked }));
        let old = with(json!(300_000), false);
        assert!(shortened_without_unlock(&old, &with(json!(0), false)));
        assert!(shortened_without_unlock(&old, &with(json!(60_000), false)));
        assert!(shortened_without_unlock(&old, &Map::new()));
        assert!(shortened_without_unlock(&old, &with(json!("soon"), false)));
        assert!(!shortened_without_unlock(&old, &with(json!(300_000), false)));
        assert!(shortened_without_unlock(&old, &with(json!(0), true)));
        assert!(!shortened_without_unlock(&with(json!(300_000), true), &with(json!(0), false)));
        assert!(!shortened_without_unlock(&with(json!(0), true), &with(json!(0), false)));
        assert!(!shortened_without_unlock(&Map::new(), &with(json!(7_000), false)));
        assert!(shortened_without_unlock(&Map::new(), &with(json!(0), false)));
    }

    #[test]
    fn the_change_is_applied_in_three_steps_that_end_locked() {
        let steps = change_steps(json!(0));
        assert_eq!(steps.each_ref().map(|(key, _)| *key), [UNLOCKED_KEY, KEY, UNLOCKED_KEY]);
        assert_eq!(steps[0].1, json!(true));
        assert_eq!(steps[1].1, json!(0));
        assert_eq!(steps[2].1, json!(false));
    }

    #[test]
    fn a_new_overlay_counts_down_from_when_it_opened() {
        let mut clock = Clock::default();
        assert_eq!(clock.wait_left(1_000), None);
        clock.opened("a", 1_000, 7_000);
        assert_eq!(clock.wait_left(1_000), Some(7_000));
        assert_eq!(clock.wait_left(4_000), Some(4_000));
        assert_eq!(clock.wait_left(8_000), Some(0));
        assert_eq!(clock.wait_left(50_000), Some(0));
    }

    #[test]
    fn showing_the_same_overlay_again_does_not_restart_the_countdown() {
        let mut clock = Clock::default();
        clock.opened("a", 0, 30_000);
        clock.opened("a", 20_000, 30_000);
        assert_eq!(clock.wait_left(20_000), Some(10_000));
    }

    #[test]
    fn a_different_overlay_starts_its_own_countdown_with_the_setting_at_that_moment() {
        let mut clock = Clock::default();
        clock.opened("a", 0, 7_000);
        clock.opened("b", 5_000, 60_000);
        assert_eq!(clock.wait_left(5_000), Some(60_000));
        assert_eq!(clock.wait_left(65_000), Some(0));
    }

    #[test]
    fn the_timeout_chosen_when_an_overlay_opened_is_the_one_that_applies() {
        let mut clock = Clock::default();
        clock.opened("a", 0, 300_000);
        clock.opened("a", 1_000, 0);
        assert_eq!(clock.wait_left(1_000), Some(299_000));
    }

    #[test]
    fn an_overlay_that_was_closed_and_opened_again_starts_over() {
        let mut clock = Clock::default();
        clock.opened("a", 0, 7_000);
        clock.closed();
        assert_eq!(clock.wait_left(100), None);
        clock.opened("a", 10_000, 7_000);
        assert_eq!(clock.wait_left(10_000), Some(7_000));
    }

    #[test]
    fn actions_are_refused_until_the_time_is_up_and_then_allowed() {
        let mut clock = Clock::default();
        assert!(clock.check(0).is_err());
        clock.opened("a", 0, 7_000);
        assert_eq!(clock.check(0).unwrap_err(), "wait 7 more second(s) before using this button");
        assert_eq!(clock.check(6_001).unwrap_err(), "wait 1 more second(s) before using this button");
        assert!(clock.check(7_000).is_ok());
        assert!(clock.check(9_999_999).is_ok());
    }

    #[test]
    fn a_zero_timeout_allows_actions_straight_away() {
        let mut clock = Clock::default();
        clock.opened("a", 500, 0);
        assert_eq!(clock.wait_left(500), Some(0));
        assert!(clock.check(500).is_ok());
    }

    #[test]
    fn a_clock_that_runs_backwards_does_not_open_the_buttons_early() {
        let mut clock = Clock::default();
        clock.opened("a", 10_000, 30_000);
        assert_eq!(clock.wait_left(5_000), Some(30_000));
        assert!(clock.check(5_000).is_err());
    }
}
