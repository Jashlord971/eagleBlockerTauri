use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

use crate::guardian;

const PRODUCT_NAME: &str = "eagleblocker";
const HIDDEN_VALUE: &str = "SystemComponent";
const UNINSTALL_ROOTS: [&str; 2] = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub key: String,
    pub name: String,
    pub from_installer: bool,
    pub hidden: bool,
}

pub trait Listing {
    fn entries(&self) -> Vec<Entry>;
    fn set_hidden(&self, key: &str, hidden: bool) -> Result<(), String>;
}

pub fn should_hide(guardian_state: Option<&str>) -> bool {
    guardian_state
        .and_then(|text| serde_json::from_str::<guardian::State>(text).ok())
        .is_some_and(|state| state.locked)
}

pub fn sync(listing: &dyn Listing, guardian_state: Option<&str>) -> Result<(), String> {
    let hidden = should_hide(guardian_state);
    listing
        .entries()
        .iter()
        .filter(|entry| entry.from_installer && entry.name.eq_ignore_ascii_case(PRODUCT_NAME))
        .filter(|entry| entry.hidden != hidden)
        .try_for_each(|entry| listing.set_hidden(&entry.key, hidden))
}

pub struct InstalledApps;

impl Listing for InstalledApps {
    fn entries(&self) -> Vec<Entry> {
        let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
        UNINSTALL_ROOTS
            .iter()
            .filter_map(|root| Some((root, machine.open_subkey_with_flags(root, KEY_READ).ok()?)))
            .flat_map(|(root, products)| {
                products
                    .enum_keys()
                    .flatten()
                    .filter_map(|product| {
                        let values = products.open_subkey_with_flags(&product, KEY_READ).ok()?;
                        Some(Entry {
                            key: format!(r"{root}\{product}"),
                            name: values.get_value("DisplayName").ok()?,
                            from_installer: values.get_value::<u32, _>("WindowsInstaller").is_ok_and(|flag| flag == 1),
                            hidden: values.get_value::<u32, _>(HIDDEN_VALUE).is_ok_and(|flag| flag == 1),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn set_hidden(&self, key: &str, hidden: bool) -> Result<(), String> {
        let values = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(key, KEY_SET_VALUE)
            .map_err(|e| e.to_string())?;
        if hidden {
            values.set_value(HIDDEN_VALUE, &1u32).map_err(|e| e.to_string())
        } else {
            values.delete_value(HIDDEN_VALUE).map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeListing(RefCell<Vec<Entry>>);

    impl Listing for FakeListing {
        fn entries(&self) -> Vec<Entry> {
            self.0.borrow().clone()
        }

        fn set_hidden(&self, key: &str, hidden: bool) -> Result<(), String> {
            self.0.borrow_mut().iter_mut().filter(|entry| entry.key == key).for_each(|entry| entry.hidden = hidden);
            Ok(())
        }
    }

    const ON: &str = r#"{"uid":"u","user_sid":"S-1","locked":true}"#;
    const UNFINISHED: &str = r#"{"uid":"u","user_sid":"S-1","locked":false}"#;

    fn entry(key: &str, name: &str, from_installer: bool) -> Entry {
        Entry { key: key.to_string(), name: name.to_string(), from_installer, hidden: false }
    }

    fn installed() -> FakeListing {
        FakeListing(RefCell::new(vec![
            entry("ours", "eagleblocker", true),
            entry("other", "Another App", true),
            entry("lookalike", "eagleblocker", false),
        ]))
    }

    fn hidden(listing: &FakeListing) -> Vec<String> {
        listing.entries().into_iter().filter(|entry| entry.hidden).map(|entry| entry.key).collect()
    }

    #[test]
    fn only_our_installed_entry_is_hidden_while_uninstall_protection_is_on() {
        let listing = installed();

        sync(&listing, Some(ON)).unwrap();

        assert_eq!(hidden(&listing), ["ours"]);
    }

    #[test]
    fn the_entry_returns_once_uninstall_protection_is_off() {
        for state in [None, Some(""), Some("not json"), Some(UNFINISHED)] {
            let listing = installed();
            sync(&listing, Some(ON)).unwrap();

            sync(&listing, state).unwrap();

            assert!(hidden(&listing).is_empty(), "{state:?}");
        }
    }

    #[test]
    fn the_product_name_matches_the_installer() {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();

        assert_eq!(config["package"]["productName"], serde_json::json!(PRODUCT_NAME));
    }
}
