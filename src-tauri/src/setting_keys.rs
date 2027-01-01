pub const PROTECTIVE_DNS_KEY: &str = "enableProtectiveDNS";
pub const CONTENT_KEY: &str = "blockSettingsSwitch";
pub const OVERLAY_KEY: &str = "overlayRestrictedContent";
pub const WATCHDOG_KEY: &str = "watchdogService";
pub const SCREEN_KEY: &str = "screenCaptureProtection";
pub const NEW_INSTALLS_KEY: &str = "blockNewInstallations";
pub const BLOCK_VMS_KEY: &str = "blockVirtualMachines";
pub const DNS_STRICT: &str = "dnsStrict";
pub const SIGNED_OUT_KEY: &str = "signedOut";
pub const LOGOUT_UNLOCKED: &str = "logoutUnlocked";
pub const SERVICE_KEY: &str = "protectiveService";
pub const SERVICE_UNLOCKED: &str = "serviceUnlocked";

pub fn signed_out(preferences: &serde_json::Map<String, serde_json::Value>) -> bool {
    preferences.get(SIGNED_OUT_KEY).and_then(serde_json::Value::as_bool).unwrap_or(false)
}
