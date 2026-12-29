use serde_json::{Map, Value};

pub const START_KEY: &str = "startTimeStamp";
pub const TICKS_KEY: &str = "startTicks";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    pub wall_ms: u64,
    pub ticks_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub wall_ms: u64,
    pub ticks_ms: Option<u64>,
}

pub fn elapsed(start: Start, now: Mark) -> u64 {
    let wall = now.wall_ms.saturating_sub(start.wall_ms);
    match start.ticks_ms.and_then(|ticks| now.ticks_ms.checked_sub(ticks)) {
        Some(ticks) => wall.min(ticks),
        None => wall,
    }
}

pub fn remaining(start: Start, delay_ms: u64, now: Mark) -> u64 {
    delay_ms.saturating_sub(elapsed(start, now))
}

fn number(entry: &Map<String, Value>, key: &str) -> Option<u64> {
    let value = entry.get(key)?;
    value.as_u64().or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

pub fn start_of(entry: &Map<String, Value>) -> Option<Start> {
    Some(Start { wall_ms: number(entry, START_KEY)?, ticks_ms: number(entry, TICKS_KEY) })
}

pub fn start_at(now: Mark, already_waited_ms: u64) -> Start {
    Start {
        wall_ms: now.wall_ms.saturating_sub(already_waited_ms),
        ticks_ms: Some(now.ticks_ms.saturating_sub(already_waited_ms)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MINUTE: u64 = 60_000;
    const HOUR: u64 = 60 * MINUTE;

    fn mark(wall_ms: u64, ticks_ms: u64) -> Mark {
        Mark { wall_ms, ticks_ms }
    }

    fn start(wall_ms: u64, ticks_ms: u64) -> Start {
        Start { wall_ms, ticks_ms: Some(ticks_ms) }
    }

    fn entry(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn an_honest_clock_counts_real_time() {
        let now = mark(1_000_000 + 5 * MINUTE, 500_000 + 5 * MINUTE);
        assert_eq!(elapsed(start(1_000_000, 500_000), now), 5 * MINUTE);
        assert_eq!(remaining(start(1_000_000, 500_000), 10 * MINUTE, now), 5 * MINUTE);
    }

    #[test]
    fn a_clock_set_forward_cannot_skip_time() {
        let now = mark(1_000_000 + 3 * HOUR, 500_000 + MINUTE);
        assert_eq!(elapsed(start(1_000_000, 500_000), now), MINUTE);
        assert_eq!(remaining(start(1_000_000, 500_000), 10 * MINUTE, now), 9 * MINUTE);
    }

    #[test]
    fn a_clock_set_forward_while_the_app_was_closed_cannot_skip_time() {
        let now = mark(5 * HOUR + 7 * MINUTE, 500_000 + 7 * MINUTE);
        assert_eq!(remaining(start(5 * HOUR, 500_000), 30 * MINUTE, now), 23 * MINUTE);
    }

    #[test]
    fn a_clock_set_back_never_counts_more_than_the_wall_clock_shows() {
        let now = mark(9 * HOUR, 500_000 + 5 * MINUTE);
        assert_eq!(elapsed(start(10 * HOUR, 500_000), now), 0);
        assert_eq!(remaining(start(10 * HOUR, 500_000), 10 * MINUTE, now), 10 * MINUTE);
    }

    #[test]
    fn after_a_restart_the_wall_clock_is_the_only_source() {
        let now = mark(1_000_000 + 2 * HOUR, 30_000);
        assert_eq!(elapsed(start(1_000_000, 900_000), now), 2 * HOUR);
    }

    #[test]
    fn a_timer_saved_without_ticks_uses_the_wall_clock() {
        let now = mark(1_000_000 + 4 * MINUTE, 99);
        let legacy = Start { wall_ms: 1_000_000, ticks_ms: None };
        assert_eq!(elapsed(legacy, now), 4 * MINUTE);
        assert_eq!(remaining(legacy, 10 * MINUTE, now), 6 * MINUTE);
    }

    #[test]
    fn a_finished_delay_has_nothing_left() {
        let now = mark(1_000_000 + 20 * MINUTE, 500_000 + 20 * MINUTE);
        assert_eq!(remaining(start(1_000_000, 500_000), 10 * MINUTE, now), 0);
    }

    #[test]
    fn a_start_in_the_future_counts_nothing() {
        let now = mark(1_000_000, 500_000 + MINUTE);
        assert_eq!(elapsed(start(2_000_000, 500_000), now), 0);
    }

    #[test]
    fn a_saved_timer_is_read_with_its_ticks() {
        let saved = entry(json!({ "startTimeStamp": 1234, "startTicks": 99 }));
        assert_eq!(start_of(&saved), Some(Start { wall_ms: 1234, ticks_ms: Some(99) }));
    }

    #[test]
    fn numbers_saved_as_text_are_still_read() {
        let saved = entry(json!({ "startTimeStamp": "1234", "startTicks": "99" }));
        assert_eq!(start_of(&saved), Some(Start { wall_ms: 1234, ticks_ms: Some(99) }));
    }

    #[test]
    fn an_old_timer_has_no_ticks_and_a_broken_one_has_no_start() {
        assert_eq!(start_of(&entry(json!({ "startTimeStamp": 1234 }))), Some(Start { wall_ms: 1234, ticks_ms: None }));
        assert_eq!(start_of(&entry(json!({ "startTicks": 99 }))), None);
        assert_eq!(start_of(&entry(json!({ "startTimeStamp": "soon" }))), None);
    }

    #[test]
    fn a_timer_resumed_part_way_starts_in_the_past_on_both_clocks() {
        let now = mark(10 * HOUR, 2 * HOUR);
        let resumed = start_at(now, 3 * MINUTE);
        assert_eq!(resumed, Start { wall_ms: 10 * HOUR - 3 * MINUTE, ticks_ms: Some(2 * HOUR - 3 * MINUTE) });
        assert_eq!(elapsed(resumed, now), 3 * MINUTE);
    }

    #[test]
    fn a_resume_near_boot_does_not_wrap_around() {
        let now = mark(10 * HOUR, MINUTE);
        let resumed = start_at(now, 5 * MINUTE);
        assert_eq!(resumed.ticks_ms, Some(0));
    }
}
