use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CLEANBOOT};

use crate::service::SERVICE_NAME;

const SAFE_BOOT: &str = r"SYSTEM\CurrentControlSet\Control\SafeBoot";
const MODES: [&str; 2] = ["Minimal", "Network"];
const VALUE: &str = "Service";

pub const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(3);

pub trait SafeBoot {
    fn value(&self, key: &str) -> Option<String>;
    fn add(&self, key: &str, value: &str) -> Result<(), String>;
    fn delete(&self, key: &str) -> Result<(), String>;
}

pub struct RealSafeBoot;

impl SafeBoot for RealSafeBoot {
    fn value(&self, key: &str) -> Option<String> {
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key).ok()?.get_value("").ok()
    }

    fn add(&self, key: &str, value: &str) -> Result<(), String> {
        let (created, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(key).map_err(|e| e.to_string())?;
        created.set_value("", &value).map_err(|e| e.to_string())
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        match RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey(key) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

fn keys() -> [String; 2] {
    MODES.map(|mode| format!(r"{SAFE_BOOT}\{mode}\{SERVICE_NAME}"))
}

pub fn register(registry: &dyn SafeBoot) -> Result<(), String> {
    for key in keys() {
        registry.add(&key, VALUE).map_err(|e| format!("could not set the service to run in Safe Mode: {e}"))?;
    }
    Ok(())
}

pub fn restore(registry: &dyn SafeBoot) -> Result<(), String> {
    for key in keys() {
        if registry.value(&key).as_deref() != Some(VALUE) {
            registry.add(&key, VALUE).map_err(|e| format!("could not restore the Safe Mode entry: {e}"))?;
        }
    }
    Ok(())
}

pub fn unregister(registry: &dyn SafeBoot) -> Result<(), String> {
    let results = keys().map(|key| registry.delete(&key));
    results
        .into_iter()
        .collect::<Result<(), String>>()
        .map_err(|e| format!("could not remove the Safe Mode entry: {e}"))
}

pub fn active() -> bool {
    !cfg!(test) && unsafe { GetSystemMetrics(SM_CLEANBOOT) } != 0
}

#[derive(Debug, PartialEq)]
pub struct Duties {
    pub watch_app: bool,
    pub firewall: bool,
}

pub fn duties(safe_mode: bool) -> Duties {
    Duties { watch_app: !safe_mode, firewall: !safe_mode }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const MINIMAL: &str = r"SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\EagleBlockerService";
    const NETWORK: &str = r"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\EagleBlockerService";

    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
        failing: bool,
        stored: RefCell<std::collections::HashMap<String, String>>,
    }

    impl Fake {
        fn record(&self, call: String) -> Result<(), String> {
            self.calls.borrow_mut().push(call);
            if self.failing { Err("denied".to_string()) } else { Ok(()) }
        }
    }

    impl SafeBoot for Fake {
        fn value(&self, key: &str) -> Option<String> {
            self.stored.borrow().get(key).cloned()
        }

        fn add(&self, key: &str, value: &str) -> Result<(), String> {
            self.record(format!("add {key} = {value}"))?;
            self.stored.borrow_mut().insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn delete(&self, key: &str) -> Result<(), String> {
            self.record(format!("delete {key}"))
        }
    }

    #[test]
    fn the_service_is_listed_for_both_kinds_of_safe_mode() {
        let registry = Fake::default();
        register(&registry).unwrap();
        unregister(&registry).unwrap();
        assert_eq!(
            *registry.calls.borrow(),
            vec![
                format!("add {MINIMAL} = Service"),
                format!("add {NETWORK} = Service"),
                format!("delete {MINIMAL}"),
                format!("delete {NETWORK}"),
            ]
        );
    }

    #[test]
    fn a_refused_change_is_reported_and_removal_still_tries_both() {
        let registry = Fake { failing: true, ..Fake::default() };
        assert!(register(&registry).is_err());
        registry.calls.borrow_mut().clear();
        assert!(unregister(&registry).is_err());
        assert_eq!(registry.calls.borrow().len(), 2);
    }

    #[test]
    fn only_a_missing_or_changed_entry_is_written_back() {
        let registry = Fake::default();
        restore(&registry).unwrap();
        assert_eq!(registry.calls.borrow().len(), 2);

        registry.calls.borrow_mut().clear();
        restore(&registry).unwrap();
        assert!(registry.calls.borrow().is_empty());

        registry.stored.borrow_mut().remove(MINIMAL);
        registry.stored.borrow_mut().insert(NETWORK.to_string(), "Driver".to_string());
        restore(&registry).unwrap();
        assert_eq!(*registry.calls.borrow(), vec![format!("add {MINIMAL} = Service"), format!("add {NETWORK} = Service")]);
        assert_eq!(CHECK_EVERY, std::time::Duration::from_secs(3));
    }

    #[test]
    fn safe_mode_leaves_the_app_and_the_firewall_alone() {
        assert_eq!(duties(true), Duties { watch_app: false, firewall: false });
        assert_eq!(duties(false), Duties { watch_app: true, firewall: true });
    }

    #[test]
    fn the_uninstaller_removes_both_safe_mode_entries() {
        let installer = include_str!("../installer/forget_settings.wxs");
        let action = installer.lines().find(|line| line.contains(r#"Id="RemoveEagleService""#)).unwrap();
        for key in keys() {
            assert!(action.contains(&format!(r"reg delete HKLM\{key} /f")), "{key}");
        }
    }
}
