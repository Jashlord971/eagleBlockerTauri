use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

const SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const ENABLED_VALUE: &str = "ProxyEnable";
const SERVER_VALUE: &str = "ProxyServer";
const SCRIPT_VALUE: &str = "AutoConfigURL";

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ProxySettings {
    pub enabled: bool,
    pub server: String,
    pub script: String,
}

pub trait ProxyRegistry {
    fn read(&self) -> ProxySettings;
    fn clear(&self) -> Result<(), String>;
}

pub struct RealProxyRegistry;

impl ProxyRegistry for RealProxyRegistry {
    fn read(&self) -> ProxySettings {
        let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(SETTINGS_KEY, KEY_READ) else {
            return ProxySettings::default();
        };
        ProxySettings {
            enabled: key.get_value::<u32, _>(ENABLED_VALUE).map(|value| value != 0).unwrap_or(false),
            server: key.get_value::<String, _>(SERVER_VALUE).unwrap_or_default(),
            script: key.get_value::<String, _>(SCRIPT_VALUE).unwrap_or_default(),
        }
    }

    fn clear(&self) -> Result<(), String> {
        let key = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(SETTINGS_KEY, KEY_SET_VALUE)
            .map_err(|e| format!("could not open the proxy settings: {e}"))?;
        key.set_value(ENABLED_VALUE, &0u32)
            .map_err(|e| format!("could not turn the proxy off: {e}"))?;
        let _ = key.delete_value(SERVER_VALUE);
        let _ = key.delete_value(SCRIPT_VALUE);
        notify_proxy_changed();
        Ok(())
    }
}

fn notify_proxy_changed() {
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

pub fn proxy_in_use(settings: &ProxySettings) -> bool {
    (settings.enabled && !settings.server.trim().is_empty()) || !settings.script.trim().is_empty()
}

pub fn remove_proxy(registry: &dyn ProxyRegistry) -> Result<bool, String> {
    if !proxy_in_use(&registry.read()) {
        return Ok(false);
    }
    registry.clear()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeProxyRegistry {
        settings: RefCell<ProxySettings>,
        clears: RefCell<u32>,
        fail: bool,
    }

    impl FakeProxyRegistry {
        fn with(enabled: bool, server: &str, script: &str) -> Self {
            FakeProxyRegistry {
                settings: RefCell::new(ProxySettings { enabled, server: server.into(), script: script.into() }),
                clears: RefCell::new(0),
                fail: false,
            }
        }
    }

    impl ProxyRegistry for FakeProxyRegistry {
        fn read(&self) -> ProxySettings {
            self.settings.borrow().clone()
        }

        fn clear(&self) -> Result<(), String> {
            if self.fail {
                return Err("denied".into());
            }
            *self.clears.borrow_mut() += 1;
            *self.settings.borrow_mut() = ProxySettings::default();
            Ok(())
        }
    }

    #[test]
    fn no_proxy_is_not_in_use() {
        assert!(!proxy_in_use(&ProxySettings::default()));
    }

    #[test]
    fn an_enabled_proxy_with_a_server_is_in_use() {
        assert!(proxy_in_use(&ProxySettings { enabled: true, server: "127.0.0.1:9150".into(), script: String::new() }));
    }

    #[test]
    fn a_disabled_proxy_is_not_in_use_even_with_a_server_left_over() {
        assert!(!proxy_in_use(&ProxySettings { enabled: false, server: "127.0.0.1:9150".into(), script: String::new() }));
    }

    #[test]
    fn an_enabled_proxy_with_no_server_is_not_in_use() {
        assert!(!proxy_in_use(&ProxySettings { enabled: true, server: "  ".into(), script: String::new() }));
    }

    #[test]
    fn a_setup_script_is_in_use() {
        assert!(proxy_in_use(&ProxySettings { enabled: false, server: String::new(), script: "http://example.test/proxy.pac".into() }));
    }

    #[test]
    fn removing_clears_a_proxy_that_is_in_use() {
        let registry = FakeProxyRegistry::with(true, "127.0.0.1:9150", "");
        assert_eq!(remove_proxy(&registry), Ok(true));
        assert_eq!(*registry.clears.borrow(), 1);
        assert!(!proxy_in_use(&registry.read()));
    }

    #[test]
    fn removing_does_nothing_when_there_is_no_proxy() {
        let registry = FakeProxyRegistry::with(false, "", "");
        assert_eq!(remove_proxy(&registry), Ok(false));
        assert_eq!(*registry.clears.borrow(), 0);
    }

    #[test]
    fn a_failed_clear_is_reported() {
        let mut registry = FakeProxyRegistry::with(true, "127.0.0.1:9150", "");
        registry.fail = true;
        assert_eq!(remove_proxy(&registry), Err("denied".to_string()));
    }
}
