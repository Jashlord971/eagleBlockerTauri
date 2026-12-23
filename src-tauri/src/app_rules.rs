use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

pub const WHITELIST: &str = "whitelistedApps";
pub const LIMITS: &str = "appUsageLimits";
pub const RAISE_ALLOWED: &str = "allowedForRaiseLimitApps";
const LONGEST_COUNTED_GAP_SECONDS: u64 = 15;

fn plain_name(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    lower.strip_suffix(".exe").map(str::to_string).unwrap_or(lower)
}

fn entries<'a>(data: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    data.get(key).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

pub fn is_whitelisted(data: &Map<String, Value>, process: &str) -> bool {
    let name = plain_name(process);
    !name.is_empty() && entries(data, WHITELIST).iter().any(|entry| plain_name(&crate::process_key(entry)) == name)
}

pub fn without_whitelisted(data: &Map<String, Value>, running: &HashSet<String>) -> HashSet<String> {
    running.iter().filter(|process| !is_whitelisted(data, process)).cloned().collect()
}

pub fn whitelist_add(data: &mut Map<String, Value>, apps: Vec<Value>, delay: u64) -> Result<(), String> {
    if delay > 0 {
        return Err("adding a whitelisted app has to wait for the delay".into());
    }
    for app in apps {
        let name = plain_name(&crate::process_key(&app));
        if name.is_empty() || is_whitelisted(data, &name) {
            continue;
        }
        crate::list_mut(data, WHITELIST).push(app);
    }
    Ok(())
}

pub fn whitelist_remove(data: &mut Map<String, Value>, process: &str) {
    let name = plain_name(process);
    crate::list_mut(data, WHITELIST).retain(|entry| plain_name(&crate::process_key(entry)) != name);
}

#[derive(Clone, Debug, PartialEq)]
pub struct Limit {
    pub process: String,
    pub display: String,
    pub minutes: u64,
}

pub fn limits(data: &Map<String, Value>) -> Vec<Limit> {
    entries(data, LIMITS)
        .iter()
        .filter_map(|entry| {
            let process = entry.get("processName").and_then(Value::as_str)?.trim().to_string();
            let minutes = entry.get("minutes").and_then(Value::as_u64)?;
            if process.is_empty() || minutes == 0 {
                return None;
            }
            let display = entry.get("displayName").and_then(Value::as_str).unwrap_or(&process).trim().to_string();
            Some(Limit { process, display, minutes })
        })
        .collect()
}

fn may_change(data: &Map<String, Value>, name: &str, delay: u64) -> bool {
    delay == 0 || entries(data, RAISE_ALLOWED).iter().any(|entry| plain_name(&crate::process_key(entry)) == name)
}

fn forget_raise_permission(data: &mut Map<String, Value>, name: &str) {
    crate::list_mut(data, RAISE_ALLOWED).retain(|entry| plain_name(&crate::process_key(entry)) != name);
}

pub fn set_limit(data: &mut Map<String, Value>, process: &str, display: &str, minutes: u64, delay: u64) -> Result<(), String> {
    let name = plain_name(process);
    if name.is_empty() {
        return Err("no app was given".into());
    }
    if minutes == 0 {
        return Err("a limit has to be at least one minute".into());
    }
    let current = limits(data).into_iter().find(|limit| plain_name(&limit.process) == name);
    let raises = current.is_some_and(|limit| minutes > limit.minutes);
    if raises && !may_change(data, &name, delay) {
        return Err("raising a limit has to wait for the delay".into());
    }
    let display = if display.trim().is_empty() { process.trim() } else { display.trim() };
    let entry = json!({ "processName": process.trim(), "displayName": display, "minutes": minutes });
    let list = crate::list_mut(data, LIMITS);
    match list.iter_mut().find(|existing| plain_name(&crate::process_key(existing)) == name) {
        Some(existing) => *existing = entry,
        None => list.push(entry),
    }
    forget_raise_permission(data, &name);
    Ok(())
}

pub fn remove_limit(data: &mut Map<String, Value>, process: &str, delay: u64) -> Result<(), String> {
    let name = plain_name(process);
    if !may_change(data, &name, delay) {
        return Err("removing a limit has to wait for the delay".into());
    }
    crate::list_mut(data, LIMITS).retain(|entry| plain_name(&crate::process_key(entry)) != name);
    forget_raise_permission(data, &name);
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Usage {
    pub day: u32,
    pub seconds: BTreeMap<String, u64>,
}

impl Usage {
    pub fn from_map(map: &Map<String, Value>) -> Usage {
        let day = map.get("day").and_then(Value::as_u64).unwrap_or(0) as u32;
        let seconds = map
            .get("seconds")
            .and_then(Value::as_object)
            .map(|used| used.iter().filter_map(|(name, value)| Some((plain_name(name), value.as_u64()?))).collect())
            .unwrap_or_default();
        Usage { day, seconds }
    }

    pub fn to_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert("day".into(), json!(self.day));
        map.insert("seconds".into(), json!(self.seconds));
        map
    }

    pub fn seconds_for(&self, process: &str) -> u64 {
        self.seconds.get(&plain_name(process)).copied().unwrap_or(0)
    }

    fn add(&mut self, today: u32, processes: &[String], elapsed: u64) {
        if self.day != today {
            self.day = today;
            self.seconds.clear();
        }
        for process in processes {
            *self.seconds.entry(plain_name(process)).or_insert(0) += elapsed;
        }
    }
}

pub fn used_up(usage: &Usage, today: u32, limit: &Limit) -> bool {
    usage.day == today && usage.seconds_for(&limit.process) >= limit.minutes * 60
}

pub struct Tracker {
    usage: Usage,
    last_tick: Option<Instant>,
    dirty: bool,
}

impl Tracker {
    pub fn new(usage: Usage) -> Tracker {
        Tracker { usage, last_tick: None, dirty: false }
    }

    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    pub fn tick(&mut self, today: u32, now: Instant, limits: &[Limit], running: &HashSet<String>) -> Option<Limit> {
        let elapsed = self
            .last_tick
            .map(|last| now.saturating_duration_since(last).as_secs().min(LONGEST_COUNTED_GAP_SECONDS))
            .unwrap_or(0);
        self.last_tick = Some(now);

        let active: Vec<String> = limits
            .iter()
            .filter(|limit| crate::process_matches_running(&limit.process, running))
            .map(|limit| limit.process.clone())
            .collect();
        if (elapsed > 0 && !active.is_empty()) || self.usage.day != today {
            self.usage.add(today, &active, elapsed);
            self.dirty = true;
        }

        limits
            .iter()
            .find(|limit| crate::process_matches_running(&limit.process, running) && used_up(&self.usage, today, limit))
            .cloned()
    }

    pub fn take_unsaved(&mut self) -> Option<Map<String, Value>> {
        if self.dirty {
            self.dirty = false;
            Some(self.usage.to_map())
        } else {
            None
        }
    }
}

pub fn today() -> u32 {
    use windows::Win32::System::SystemInformation::GetLocalTime;
    let now = unsafe { GetLocalTime() };
    now.wYear as u32 * 10_000 + now.wMonth as u32 * 100 + now.wDay as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn data(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn running(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn game(minutes: u64) -> Limit {
        Limit { process: "Game.exe".into(), display: "Game".into(), minutes }
    }

    #[test]
    fn a_whitelisted_app_is_matched_with_or_without_exe_and_in_any_case() {
        let data = data(json!({ "whitelistedApps": ["Tor Browser.exe", { "processName": "psiphon3.exe", "displayName": "Psiphon" }] }));
        for name in ["tor browser.exe", "TOR BROWSER", "psiphon3", "Psiphon3.EXE"] {
            assert!(is_whitelisted(&data, name), "{name}");
        }
        for name in ["", "  ", "openvpn.exe"] {
            assert!(!is_whitelisted(&data, name), "{name}");
        }
        assert!(!is_whitelisted(&Map::new(), "tor browser.exe"));
    }

    #[test]
    fn whitelisted_apps_are_taken_out_of_the_running_set() {
        let data = data(json!({ "whitelistedApps": ["psiphon3.exe"] }));
        let left = without_whitelisted(&data, &running(&["psiphon3.exe", "openvpn.exe", "explorer.exe"]));
        assert_eq!(left, running(&["openvpn.exe", "explorer.exe"]));
    }

    #[test]
    fn adding_to_the_whitelist_is_instant_only_without_a_delay() {
        let mut data = Map::new();
        let apps = vec![json!({ "processName": "a.exe", "displayName": "A" }), json!({ "processName": "A.EXE" }), json!({ "processName": " " })];
        assert!(whitelist_add(&mut data, apps.clone(), 5_000).is_err());
        assert!(data.get(WHITELIST).is_none());
        whitelist_add(&mut data, apps, 0).unwrap();
        assert_eq!(data[WHITELIST], json!([{ "processName": "a.exe", "displayName": "A" }]));
    }

    #[test]
    fn removing_from_the_whitelist_is_always_allowed() {
        let mut data = data(json!({ "whitelistedApps": ["a.exe", { "processName": "b.exe" }, "c.exe"] }));
        whitelist_remove(&mut data, "A");
        whitelist_remove(&mut data, "b.EXE");
        assert_eq!(data[WHITELIST], json!(["c.exe"]));
    }

    #[test]
    fn a_new_or_lower_limit_is_instant_and_a_higher_one_waits_for_the_delay() {
        let mut data = Map::new();
        set_limit(&mut data, "Game.exe", "Game", 60, 5_000).unwrap();
        set_limit(&mut data, "game.exe", "Game", 30, 5_000).unwrap();
        assert_eq!(limits(&data), vec![Limit { process: "game.exe".into(), display: "Game".into(), minutes: 30 }]);
        assert!(set_limit(&mut data, "Game.exe", "Game", 45, 5_000).is_err());
        assert_eq!(limits(&data)[0].minutes, 30);
        set_limit(&mut data, "Game.exe", "Game", 45, 0).unwrap();
        assert_eq!(limits(&data)[0].minutes, 45);
        assert_eq!(limits(&data).len(), 1);
    }

    #[test]
    fn a_finished_delay_lets_one_raise_through() {
        let mut data = data(json!({
            "appUsageLimits": [{ "processName": "game.exe", "displayName": "Game", "minutes": 30 }],
            "allowedForRaiseLimitApps": ["game.exe"]
        }));
        set_limit(&mut data, "game.exe", "Game", 90, 5_000).unwrap();
        assert_eq!(limits(&data)[0].minutes, 90);
        assert_eq!(data[RAISE_ALLOWED], json!([]));
        assert!(set_limit(&mut data, "game.exe", "Game", 120, 5_000).is_err());
    }

    #[test]
    fn a_limit_needs_an_app_and_at_least_a_minute() {
        let mut data = Map::new();
        assert!(set_limit(&mut data, "  ", "x", 10, 0).is_err());
        assert!(set_limit(&mut data, "a.exe", "x", 0, 0).is_err());
        assert!(data.is_empty());
    }

    #[test]
    fn removing_a_limit_waits_for_the_delay_unless_it_was_allowed() {
        let mut data = data(json!({ "appUsageLimits": [{ "processName": "game.exe", "minutes": 30 }] }));
        assert!(remove_limit(&mut data, "game.exe", 5_000).is_err());
        assert_eq!(limits(&data).len(), 1);
        data.insert(RAISE_ALLOWED.into(), json!(["Game.exe"]));
        remove_limit(&mut data, "GAME", 5_000).unwrap();
        assert!(limits(&data).is_empty());
        assert_eq!(data[RAISE_ALLOWED], json!([]));
        let mut other = Map::new();
        set_limit(&mut other, "a.exe", "A", 5, 0).unwrap();
        remove_limit(&mut other, "a.exe", 0).unwrap();
        assert!(limits(&other).is_empty());
    }

    #[test]
    fn damaged_limits_are_skipped() {
        let data = data(json!({ "appUsageLimits": ["x.exe", { "processName": "a.exe" }, { "processName": "", "minutes": 5 }, { "processName": "b.exe", "minutes": 0 }, { "processName": "c.exe", "minutes": "9" }, { "processName": "d.exe", "minutes": 7 }] }));
        assert_eq!(limits(&data), vec![Limit { process: "d.exe".into(), display: "d.exe".into(), minutes: 7 }]);
        assert!(limits(&Map::new()).is_empty());
    }

    #[test]
    fn time_counts_only_while_the_limited_app_runs() {
        let start = Instant::now();
        let limits = [game(1)];
        let mut tracker = Tracker::new(Usage::default());
        assert!(tracker.tick(20260101, start, &limits, &running(&["game.exe"])).is_none());
        assert!(tracker.tick(20260101, start + Duration::from_secs(4), &limits, &running(&["game.exe"])).is_none());
        assert_eq!(tracker.usage().seconds_for("game.exe"), 4);
        assert!(tracker.tick(20260101, start + Duration::from_secs(8), &limits, &running(&["explorer.exe"])).is_none());
        assert_eq!(tracker.usage().seconds_for("game.exe"), 4);
    }

    #[test]
    fn the_app_is_flagged_once_its_minutes_are_used_and_only_while_it_runs() {
        let start = Instant::now();
        let limits = [game(1)];
        let mut tracker = Tracker::new(Usage::default());
        let mut flagged = None;
        for step in 0..=20u64 {
            flagged = tracker.tick(20260101, start + Duration::from_secs(step * 4), &limits, &running(&["game.exe"]));
            if flagged.is_some() {
                assert!(tracker.usage().seconds_for("game.exe") >= 60);
                break;
            }
        }
        assert_eq!(flagged, Some(game(1)));
        let later = start + Duration::from_secs(200);
        assert!(tracker.tick(20260101, later, &limits, &running(&["explorer.exe"])).is_none());
        assert!(tracker.tick(20260101, later + Duration::from_secs(4), &limits, &running(&["game.exe"])).is_some());
    }

    #[test]
    fn a_long_gap_such_as_sleep_counts_for_no_more_than_fifteen_seconds() {
        let start = Instant::now();
        let limits = [game(600)];
        let mut tracker = Tracker::new(Usage::default());
        tracker.tick(20260101, start, &limits, &running(&["game.exe"]));
        tracker.tick(20260101, start + Duration::from_secs(8 * 3600), &limits, &running(&["game.exe"]));
        assert_eq!(tracker.usage().seconds_for("game.exe"), 15);
    }

    #[test]
    fn a_new_day_starts_from_zero() {
        let start = Instant::now();
        let limits = [game(1)];
        let mut tracker = Tracker::new(Usage { day: 20260101, seconds: BTreeMap::from([("game".to_string(), 3600)]) });
        assert!(tracker.tick(20260101, start, &limits, &running(&["game.exe"])).is_some());
        assert!(tracker.tick(20260102, start + Duration::from_secs(4), &limits, &running(&["game.exe"])).is_none());
        assert_eq!(tracker.usage().day, 20260102);
        assert_eq!(tracker.usage().seconds_for("game.exe"), 4);
    }

    #[test]
    fn usage_survives_being_saved_and_loaded_and_unsaved_changes_are_reported_once() {
        let start = Instant::now();
        let limits = [game(60)];
        let mut tracker = Tracker::new(Usage::default());
        assert!(tracker.take_unsaved().is_none());
        tracker.tick(20260101, start, &limits, &running(&["game.exe"]));
        tracker.tick(20260101, start + Duration::from_secs(4), &limits, &running(&["game.exe"]));
        let saved = tracker.take_unsaved().unwrap();
        assert!(tracker.take_unsaved().is_none());
        assert_eq!(Usage::from_map(&saved), tracker.usage().clone());
        assert_eq!(Usage::from_map(&Map::new()), Usage::default());
        assert_eq!(Usage::from_map(&data(json!({ "day": "x", "seconds": { "a": "b", "c.exe": 5 } }))).seconds, BTreeMap::from([("c".to_string(), 5)]));
    }

    #[test]
    fn an_app_that_is_not_limited_is_never_counted_or_flagged() {
        let start = Instant::now();
        let mut tracker = Tracker::new(Usage::default());
        assert!(tracker.tick(20260101, start, &[], &running(&["game.exe"])).is_none());
        assert!(tracker.tick(20260101, start + Duration::from_secs(4), &[], &running(&["game.exe"])).is_none());
        assert!(tracker.usage().seconds.is_empty());
    }
}
