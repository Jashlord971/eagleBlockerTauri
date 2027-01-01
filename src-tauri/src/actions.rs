use serde_json::Value;

use crate::{accountability, app_rules, approval, change_approval, overlay_guard, site_rules, uninstall_gate};

const OVERLAY_SWITCH: &str = crate::OVERLAY_KEY;

const PLAIN_SWITCHES: [(&str, &str); 3] = [
    (OVERLAY_SWITCH, "turn off the restricted content overlay"),
    (crate::new_installs::SWITCH, "turn off blocking of new installations"),
    (crate::BLOCK_VMS_KEY, "turn off blocking of virtual machines"),
];

const SWITCHES: [(&str, &str, &str); 6] = [
    (crate::SERVICE_KEY, crate::SERVICE_UNLOCKED, "turn off Protective Service"),
    (crate::PROTECTIVE_DNS_KEY, crate::DNS_UNLOCKED, "turn off Protective DNS"),
    (crate::DNS_LENIENT_REQUEST, crate::DNS_LENIENT_UNLOCKED, "switch to less strict DNS"),
    (crate::CONTENT_KEY, crate::SETTINGS_UNLOCKED, "turn off Content Protection and Protective DNS"),
    (crate::WATCHDOG_KEY, crate::WATCHDOG_UNLOCKED, "turn off Settings and App Protection"),
    (crate::SCREEN_KEY, crate::SCREEN_UNLOCKED, "turn off screen protection"),
];

const LISTS: [(&str, &str); 4] = [
    ("allowedForUnblockWebsites", "unblock the website"),
    ("allowedForUnblockApps", "unblock the app"),
    (site_rules::WHITELIST, "whitelist the website"),
    (app_rules::RAISE_ALLOWED, "loosen or remove the limit on"),
];

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    ShortenDelay(u64),
    ShortenOverlayTimeout(u64),
    Unlock { flag: &'static str, wording: &'static str },
    TurnOff { key: &'static str, wording: &'static str },
    SetApproval(&'static str),
    Allow { list: &'static str, item: String, wording: &'static str },
    LogOut,
    SeeGuardianPassword,
    MoveAccount,
    Uninstall,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Write {
    Preference(&'static str, Value),
    Allow(&'static str, String),
    SignOut,
}

pub trait Effects {
    fn preference(&mut self, key: &str, value: Value) -> Result<(), String>;
    fn allow(&mut self, list: &str, item: &str) -> Result<(), String>;
    fn sign_out(&mut self) -> Result<(), String>;
}

pub fn unlock_flag(setting_id: &str) -> Option<&'static str> {
    SWITCHES.iter().find(|(id, _, _)| *id == setting_id).map(|(_, flag, _)| *flag)
}

pub const GUARDIAN_RELEASE: &str = "guardianRelease";
pub const ACCOUNT_RELEASE: &str = "accountRelease";

pub fn of(setting_id: &str, target: Option<u64>) -> Option<Action> {
    if setting_id == GUARDIAN_RELEASE {
        return Some(Action::SeeGuardianPassword);
    }
    if setting_id == ACCOUNT_RELEASE {
        return Some(Action::MoveAccount);
    }
    if setting_id == crate::DELAY_SETTINGS {
        return target.map(Action::ShortenDelay);
    }
    if setting_id == overlay_guard::KEY {
        return target
            .filter(|ms| overlay_guard::option_of(&Value::from(*ms)).is_some())
            .map(Action::ShortenOverlayTimeout);
    }
    if setting_id == change_approval::KEY {
        return target
            .and_then(change_approval::choice_of)
            .filter(|choice| *choice != change_approval::PARTNER)
            .map(Action::SetApproval);
    }
    if target.is_some() {
        return None;
    }
    if setting_id == approval::LOGOUT {
        return Some(Action::LogOut);
    }
    if setting_id == uninstall_gate::SETTING_ID {
        return Some(Action::Uninstall);
    }
    if let Some((key, wording)) = PLAIN_SWITCHES.iter().find(|(id, _)| *id == setting_id) {
        return Some(Action::TurnOff { key, wording });
    }
    if let Some((_, flag, wording)) = SWITCHES.iter().find(|(id, _, _)| *id == setting_id) {
        return Some(Action::Unlock { flag, wording });
    }
    let (list, item) = setting_id.split_once("-->")?;
    let (list, wording) = LISTS.iter().find(|(name, _)| *name == list)?;
    (!item.is_empty()).then(|| Action::Allow { list, item: item.to_string(), wording })
}

fn duration(ms: u64) -> String {
    let units = [(86_400_000, "day"), (3_600_000, "hour"), (60_000, "minute"), (1_000, "second")];
    let (size, name) = units.into_iter().find(|(size, _)| ms >= *size).unwrap_or(units[3]);
    let count = (ms as f64 / size as f64 * 10.0).round() / 10.0;
    format!("{count} {name}{}", if count == 1.0 { "" } else { "s" })
}

impl Action {
    pub fn writes(&self) -> Vec<Write> {
        let steps = |steps: [(&'static str, Value); 3]| {
            steps.into_iter().map(|(key, value)| Write::Preference(key, value)).collect()
        };
        match self {
            Action::ShortenDelay(ms) => steps(crate::delay_change_steps(Value::from(*ms))),
            Action::ShortenOverlayTimeout(ms) => steps(overlay_guard::change_steps(Value::from(*ms))),
            Action::Unlock { flag, .. } if *flag == crate::SETTINGS_UNLOCKED => [crate::DNS_UNLOCKED, crate::SETTINGS_UNLOCKED]
                .map(|flag| Write::Preference(flag, Value::Bool(true)))
                .to_vec(),
            Action::Unlock { flag, .. } => vec![Write::Preference(flag, Value::Bool(true))],
            Action::TurnOff { key, .. } => vec![Write::Preference(key, Value::Bool(false))],
            Action::SetApproval(choice) => vec![Write::Preference(change_approval::KEY, Value::from(*choice))],
            Action::Allow { list, item, .. } => vec![Write::Allow(list, item.clone())],
            Action::LogOut => vec![Write::SignOut],
            Action::SeeGuardianPassword | Action::MoveAccount => Vec::new(),
            Action::Uninstall => vec![Write::Preference(
                uninstall_gate::ALLOWED_UNTIL_KEY,
                Value::from(accountability::now_ms() + uninstall_gate::WINDOW_MS),
            )],
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Action::ShortenDelay(ms) => format!("shorten the delay to {}", duration(*ms)),
            Action::ShortenOverlayTimeout(0) => "shorten the overlay timeout to nothing".to_string(),
            Action::ShortenOverlayTimeout(ms) => format!("shorten the overlay timeout to {}", duration(*ms)),
            Action::Unlock { wording, .. } => wording.to_string(),
            Action::TurnOff { wording, .. } => wording.to_string(),
            Action::SetApproval(change_approval::DELAY) => "change how changes are approved to the time delay".to_string(),
            Action::SetApproval(_) => "change how changes are approved to asking you every time".to_string(),
            Action::Allow { item, wording, .. } => format!("{wording} {item}"),
            Action::LogOut => "log out".to_string(),
            Action::SeeGuardianPassword => "see the password that removes Eagle Blocker".to_string(),
            Action::MoveAccount => "sign in on a new PC and sign out the old one".to_string(),
            Action::Uninstall => "uninstall Eagle Blocker".to_string(),
        }
    }
}

fn write(step: &Write, effects: &mut dyn Effects) -> Result<(), String> {
    match step {
        Write::Preference(key, value) => effects.preference(key, value.clone()),
        Write::Allow(list, item) => effects.allow(list, item),
        Write::SignOut => effects.sign_out(),
    }
}

pub fn perform(action: &Action, effects: &mut dyn Effects) -> Result<(), String> {
    let steps = action.writes();
    for step in &steps {
        if let Err(error) = write(step, effects) {
            let relocks = matches!(action, Action::ShortenDelay(_) | Action::ShortenOverlayTimeout(_));
            if let Some(relock) = steps.last().filter(|_| relocks) {
                let _ = write(relock, effects);
            }
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Default)]
    struct FakeEffects {
        done: Vec<Write>,
        failing_key: &'static str,
    }

    impl Effects for FakeEffects {
        fn preference(&mut self, key: &str, value: Value) -> Result<(), String> {
            if key == self.failing_key {
                return Err("disk full".to_string());
            }
            let key = [
                crate::DELAY_SETTINGS,
                crate::DELAY_UNLOCKED,
                crate::DNS_UNLOCKED,
                OVERLAY_SWITCH,
            ]
            .into_iter()
            .find(|known| *known == key)
            .unwrap_or("other");
            self.done.push(Write::Preference(key, value));
            Ok(())
        }

        fn allow(&mut self, _list: &str, item: &str) -> Result<(), String> {
            self.done.push(Write::Allow("list", item.to_string()));
            Ok(())
        }

        fn sign_out(&mut self) -> Result<(), String> {
            self.done.push(Write::SignOut);
            Ok(())
        }
    }

    #[test]
    fn every_loosening_change_is_listed_with_its_writes_and_wording() {
        let cases = [
            ("delayTimeOut", Some(3_600_000), "shorten the delay to 1 hour", 3),
            ("overlayTimeout", Some(30_000), "shorten the overlay timeout to 30 seconds", 3),
            (crate::PROTECTIVE_DNS_KEY, None, "turn off Protective DNS", 1),
            ("dnsLenient", None, "switch to less strict DNS", 1),
            (crate::CONTENT_KEY, None, "turn off Content Protection and Protective DNS", 2),
            (crate::WATCHDOG_KEY, None, "turn off Settings and App Protection", 1),
            (crate::SCREEN_KEY, None, "turn off screen protection", 1),
            (crate::OVERLAY_KEY, None, "turn off the restricted content overlay", 1),
            (crate::NEW_INSTALLS_KEY, None, "turn off blocking of new installations", 1),
            (crate::BLOCK_VMS_KEY, None, "turn off blocking of virtual machines", 1),
            ("changeApproval", Some(1), "change how changes are approved to the time delay", 1),
            ("changeApproval", Some(0), "change how changes are approved to asking you every time", 1),
            ("allowedForUnblockWebsites-->a.com", None, "unblock the website a.com", 1),
            ("allowedForUnblockApps-->game.exe", None, "unblock the app game.exe", 1),
            ("whitelistedWebsites-->a.com", None, "whitelist the website a.com", 1),
            ("allowedForRaiseLimitApps-->game.exe", None, "loosen or remove the limit on game.exe", 1),
            ("logout", None, "log out", 1),
            ("uninstallPermit", None, "uninstall Eagle Blocker", 1),
        ];
        for (setting_id, target, wording, writes) in cases {
            let action = of(setting_id, target).unwrap_or_else(|| panic!("{setting_id}"));
            assert_eq!(action.describe(), wording);
            assert_eq!(action.writes().len(), writes, "{setting_id}");
        }
    }

    #[test]
    fn anything_else_is_not_a_change_that_can_be_asked_for() {
        for (setting_id, target) in [
            ("delayTimeOut", None),
            ("overlayTimeout", Some(1)),
            ("overlayUnlocked", None),
            ("delayUnlocked", None),
            ("autoStart", None),
            ("enforceSafeSearch", None),
            ("blockedWebsites-->a.com", None),
            ("allowedForUnblockApps-->", None),
            ("approvalMode", None),
        ] {
            assert_eq!(of(setting_id, target), None, "{setting_id}");
        }
    }

    #[test]
    fn performing_an_action_does_exactly_its_listed_writes() {
        let mut effects = FakeEffects::default();
        perform(&of("delayTimeOut", Some(1000)).unwrap(), &mut effects).unwrap();
        assert_eq!(
            effects.done,
            vec![
                Write::Preference(crate::DELAY_UNLOCKED, json!(true)),
                Write::Preference(crate::DELAY_SETTINGS, json!(1000)),
                Write::Preference(crate::DELAY_UNLOCKED, json!(false)),
            ]
        );

        let mut effects = FakeEffects::default();
        perform(&of("allowedForUnblockApps-->game.exe", None).unwrap(), &mut effects).unwrap();
        perform(&of("logout", None).unwrap(), &mut effects).unwrap();
        assert_eq!(effects.done, vec![Write::Allow("list", "game.exe".to_string()), Write::SignOut]);
    }

    #[test]
    fn a_partner_sees_what_releasing_the_password_means_and_it_changes_nothing_here() {
        let action = of(GUARDIAN_RELEASE, Some(0)).unwrap();
        assert_eq!(action.describe(), "see the password that removes Eagle Blocker");
        assert!(action.writes().is_empty());
    }

    #[test]
    fn a_failed_delay_change_is_locked_again() {
        let mut effects = FakeEffects { failing_key: crate::DELAY_SETTINGS, ..FakeEffects::default() };
        assert!(perform(&of("delayTimeOut", Some(1000)).unwrap(), &mut effects).is_err());
        assert_eq!(effects.done.last(), Some(&Write::Preference(crate::DELAY_UNLOCKED, json!(false))));
    }
}
