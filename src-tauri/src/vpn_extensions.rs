use serde_json::{json, Value};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

pub const POLICY_ROOT: &str = r"HKLM\SOFTWARE\Policies";
const POLICY_PARENT: &str = r"SOFTWARE\Policies";
const SETTINGS_VALUE: &str = "ExtensionSettings";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const UNSAFE_FOR_COMMAND: [char; 6] = ['&', '|', '<', '>', '^', '%'];

pub fn browser_for_process(process: &str) -> Option<&'static str> {
    match process.to_ascii_lowercase().as_str() {
        "chrome.exe" => Some("Chrome"),
        "msedge.exe" => Some("Edge"),
        "brave.exe" => Some("Brave"),
        _ => None,
    }
}

pub fn policy_folder(browser: &str) -> Option<&'static str> {
    match browser {
        "Chrome" => Some(r"Google\Chrome"),
        "Edge" => Some(r"Microsoft\Edge"),
        "Brave" => Some(r"BraveSoftware\Brave"),
        _ => None,
    }
}

pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
}

pub fn vpn_extension_ids(extensions: &[Value], browser: &str) -> Vec<String> {
    let flag = |extension: &Value, key: &str| extension.get(key).and_then(Value::as_bool).unwrap_or(false);
    let mut ids: Vec<String> = Vec::new();
    for extension in extensions {
        let id = extension.get("id").and_then(Value::as_str).unwrap_or("");
        let same_browser = extension.get("browser").and_then(Value::as_str) == Some(browser);
        if same_browser
            && flag(extension, "is_vpn")
            && flag(extension, "has_proxy_permission")
            && valid_extension_id(id)
            && !ids.iter().any(|known| known == id)
        {
            ids.push(id.to_string());
        }
    }
    ids
}

pub trait SettingsRegistry {
    fn extension_settings(&self, folder: &str) -> Option<String>;
}

pub struct RealSettingsRegistry;

impl SettingsRegistry for RealSettingsRegistry {
    fn extension_settings(&self, folder: &str) -> Option<String> {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(format!(r"{POLICY_PARENT}\{folder}"), KEY_READ)
            .ok()?
            .get_value::<String, _>(SETTINGS_VALUE)
            .ok()
    }
}

pub fn merged_settings(existing: Option<&str>, ids: &[String]) -> Result<Option<String>, String> {
    if ids.is_empty() {
        return Ok(None);
    }
    let mut settings = match existing.map(str::trim).filter(|text| !text.is_empty()) {
        None => serde_json::Map::new(),
        Some(text) => match serde_json::from_str::<Value>(text) {
            Ok(Value::Object(map)) => map,
            _ => return Err("the browser's extension policy is not valid JSON, so it was left alone".to_string()),
        },
    };
    let mut changed = false;
    for id in ids {
        let entry = settings.entry(id.clone()).or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        if let Some(object) = entry.as_object_mut() {
            if object.get("installation_mode").and_then(Value::as_str) != Some("removed") {
                object.insert("installation_mode".to_string(), json!("removed"));
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(None);
    }
    let text = serde_json::to_string(&Value::Object(settings)).map_err(|e| e.to_string())?;
    if text.contains(UNSAFE_FOR_COMMAND) {
        return Err("the existing extension policy has characters that cannot be written safely".to_string());
    }
    Ok(Some(text))
}

pub fn removal_command(policies: &str, folder: &str, settings_json: &str) -> String {
    format!(
        r#"reg add {policies}\{folder} /v {SETTINGS_VALUE} /t REG_SZ /d "{}" /f"#,
        settings_json.replace('"', r#"\""#)
    )
}

#[derive(Debug, PartialEq)]
pub struct RemovalPlan {
    pub extensions: usize,
    pub command: Option<String>,
}

pub fn plan_removal(
    extensions: &[Value],
    browser: &str,
    registry: &dyn SettingsRegistry,
) -> Result<RemovalPlan, String> {
    let folder = policy_folder(browser).ok_or("that browser is not supported")?;
    let ids = vpn_extension_ids(extensions, browser);
    let merged = merged_settings(registry.extension_settings(folder).as_deref(), &ids)?;
    Ok(RemovalPlan {
        extensions: ids.len(),
        command: merged.map(|settings| removal_command(POLICY_ROOT, folder, &settings)),
    })
}

pub fn groups_include_administrators(whoami_csv: &str) -> bool {
    whoami_csv
        .lines()
        .flat_map(|line| line.split(','))
        .any(|field| field.trim().trim_matches('"') == ADMINISTRATORS_SID)
}

pub fn current_user_is_admin() -> bool {
    crate::run_hidden_output("whoami", &["/groups", "/fo", "csv", "/nh"])
        .map(|output| groups_include_administrators(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDGE_VPN: &str = "dalhgafbhpdolibignjckpmiejgfddjp";
    const OTHER_VPN: &str = "ponmlkjihgfedcbaponmlkjihgfedcba";

    struct FakeSettings(Option<String>);

    impl SettingsRegistry for FakeSettings {
        fn extension_settings(&self, _folder: &str) -> Option<String> {
            self.0.clone()
        }
    }

    fn extension(browser: &str, id: &str, vpn: bool, proxy: bool) -> Value {
        json!({"id": id, "browser": browser, "is_vpn": vpn, "has_proxy_permission": proxy})
    }

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn only_chrome_edge_and_brave_map_to_a_browser() {
        assert_eq!(browser_for_process("msedge.exe"), Some("Edge"));
        assert_eq!(browser_for_process("MSEdge.EXE"), Some("Edge"));
        assert_eq!(browser_for_process("chrome.exe"), Some("Chrome"));
        assert_eq!(browser_for_process("brave.exe"), Some("Brave"));
        assert_eq!(browser_for_process("BRAVE.exe"), Some("Brave"));
        assert_eq!(browser_for_process("firefox.exe"), None);
    }

    #[test]
    fn each_browser_has_its_own_policy_folder() {
        assert_eq!(policy_folder("Edge"), Some(r"Microsoft\Edge"));
        assert_eq!(policy_folder("Chrome"), Some(r"Google\Chrome"));
        assert_eq!(policy_folder("Brave"), Some(r"BraveSoftware\Brave"));
        assert_eq!(policy_folder("Firefox"), None);
    }

    #[test]
    fn an_extension_id_is_32_letters_a_to_p_and_nothing_else() {
        assert!(valid_extension_id(EDGE_VPN));
        assert!(!valid_extension_id("short"));
        assert!(!valid_extension_id(&format!("{EDGE_VPN}a")));
        assert!(!valid_extension_id("dalhgafbhpdolibignjckpmiejgfddjz"));
        assert!(!valid_extension_id("DALHGAFBHPDOLIBIGNJCKPMIEJGFDDJP"));
        assert!(!valid_extension_id(&format!("{} & calc", &EDGE_VPN[..24])));
        assert!(!valid_extension_id(""));
    }

    #[test]
    fn only_vpn_extensions_of_that_browser_are_picked() {
        let extensions = vec![
            extension("Edge", EDGE_VPN, true, true),
            extension("Chrome", OTHER_VPN, true, true),
            extension("Edge", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false, true),
            extension("Edge", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true, false),
        ];
        assert_eq!(vpn_extension_ids(&extensions, "Edge"), vec![EDGE_VPN.to_string()]);
        assert_eq!(vpn_extension_ids(&extensions, "Chrome"), vec![OTHER_VPN.to_string()]);
        assert!(vpn_extension_ids(&extensions, "Brave").is_empty());
    }

    #[test]
    fn an_extension_in_two_profiles_is_listed_once() {
        let extensions = vec![extension("Edge", EDGE_VPN, true, true), extension("Edge", EDGE_VPN, true, true)];
        assert_eq!(vpn_extension_ids(&extensions, "Edge").len(), 1);
    }

    #[test]
    fn an_id_that_could_inject_a_command_is_never_picked() {
        let extensions = vec![
            extension("Edge", "x /f && calc && reg add", true, true),
            extension("Edge", "..\\..\\evil", true, true),
        ];
        assert!(vpn_extension_ids(&extensions, "Edge").is_empty());
    }

    #[test]
    fn with_no_policy_yet_every_vpn_extension_is_marked_removed() {
        let ids = vec![EDGE_VPN.to_string(), OTHER_VPN.to_string()];
        let text = merged_settings(None, &ids).unwrap().unwrap();
        assert_eq!(
            parsed(&text),
            json!({EDGE_VPN: {"installation_mode": "removed"}, OTHER_VPN: {"installation_mode": "removed"}})
        );
    }

    #[test]
    fn an_empty_policy_value_is_treated_as_no_policy() {
        let text = merged_settings(Some("  "), &[EDGE_VPN.to_string()]).unwrap().unwrap();
        assert_eq!(parsed(&text), json!({EDGE_VPN: {"installation_mode": "removed"}}));
    }

    #[test]
    fn an_admins_existing_rules_are_kept() {
        let existing = r#"{"*":{"installation_mode":"allowed"},"someoneelsesextensionaaaaaaaaa":{"installation_mode":"force_installed","update_url":"https://example.com/update"}}"#;
        let text = merged_settings(Some(existing), &[EDGE_VPN.to_string()]).unwrap().unwrap();
        let merged = parsed(&text);
        assert_eq!(merged["*"], json!({"installation_mode": "allowed"}));
        assert_eq!(merged["someoneelsesextensionaaaaaaaaa"]["installation_mode"], json!("force_installed"));
        assert_eq!(merged[EDGE_VPN], json!({"installation_mode": "removed"}));
    }

    #[test]
    fn other_settings_on_the_same_extension_are_kept() {
        let existing = format!(r#"{{"{EDGE_VPN}":{{"installation_mode":"allowed","toolbar_pin":"force_pinned"}}}}"#);
        let text = merged_settings(Some(&existing), &[EDGE_VPN.to_string()]).unwrap().unwrap();
        assert_eq!(
            parsed(&text)[EDGE_VPN],
            json!({"installation_mode": "removed", "toolbar_pin": "force_pinned"})
        );
    }

    #[test]
    fn an_extension_already_marked_removed_needs_no_change() {
        let existing = format!(r#"{{"{EDGE_VPN}":{{"installation_mode":"removed"}}}}"#);
        assert_eq!(merged_settings(Some(&existing), &[EDGE_VPN.to_string()]), Ok(None));
    }

    #[test]
    fn no_vpn_extensions_means_no_change() {
        assert_eq!(merged_settings(Some(r#"{"*":{}}"#), &[]), Ok(None));
    }

    #[test]
    fn a_broken_existing_policy_is_never_overwritten() {
        assert!(merged_settings(Some("{not json"), &[EDGE_VPN.to_string()]).is_err());
        assert!(merged_settings(Some("[1,2]"), &[EDGE_VPN.to_string()]).is_err());
    }

    #[test]
    fn an_existing_policy_with_shell_characters_is_refused() {
        let existing = r#"{"x":{"update_url":"https://example.com/a?b=1&c=2"}}"#;
        assert!(merged_settings(Some(existing), &[EDGE_VPN.to_string()]).is_err());
    }

    #[test]
    fn the_command_writes_one_json_value_with_its_quotes_escaped() {
        let command = removal_command(r"HKLM\Fake", r"Microsoft\Edge", r#"{"a":{"installation_mode":"removed"}}"#);
        assert_eq!(
            command,
            r#"reg add HKLM\Fake\Microsoft\Edge /v ExtensionSettings /t REG_SZ /d "{\"a\":{\"installation_mode\":\"removed\"}}" /f"#
        );
    }

    #[test]
    fn a_plan_names_the_extensions_and_builds_the_command() {
        let extensions = vec![extension("Edge", EDGE_VPN, true, true)];
        let plan = plan_removal(&extensions, "Edge", &FakeSettings(None)).unwrap();
        assert_eq!(plan.extensions, 1);
        let command = plan.command.unwrap();
        assert!(command.starts_with(r"reg add HKLM\SOFTWARE\Policies\Microsoft\Edge /v ExtensionSettings /t REG_SZ /d "));
        assert!(command.contains(&format!(r#"\"{EDGE_VPN}\":{{\"installation_mode\":\"removed\"}}"#)));
        assert!(command.ends_with(" /f"));
    }

    #[test]
    fn a_plan_for_a_browser_that_already_removes_them_has_no_command() {
        let extensions = vec![extension("Edge", EDGE_VPN, true, true)];
        let registry = FakeSettings(Some(format!(r#"{{"{EDGE_VPN}":{{"installation_mode":"removed"}}}}"#)));
        let plan = plan_removal(&extensions, "Edge", &registry).unwrap();
        assert_eq!(plan, RemovalPlan { extensions: 1, command: None });
    }

    #[test]
    fn a_plan_with_no_vpn_extensions_does_nothing() {
        let plan = plan_removal(&[extension("Edge", EDGE_VPN, false, true)], "Edge", &FakeSettings(None)).unwrap();
        assert_eq!(plan, RemovalPlan { extensions: 0, command: None });
    }

    #[test]
    fn a_plan_for_an_unsupported_browser_is_refused() {
        assert!(plan_removal(&[], "Firefox", &FakeSettings(None)).is_err());
    }

    #[test]
    fn administrators_are_found_even_when_the_group_is_deny_only() {
        let admin = "\"BUILTIN\\Users\",\"Alias\",\"S-1-5-32-545\",\"Mandatory group, Enabled by default, Enabled group\"\r\n\"BUILTIN\\Administrators\",\"Alias\",\"S-1-5-32-544\",\"Group used for deny only\"\r\n";
        assert!(groups_include_administrators(admin));
    }

    #[test]
    fn a_standard_user_is_not_an_administrator() {
        let standard = "\"Everyone\",\"Well-known group\",\"S-1-1-0\",\"Mandatory group\"\r\n\"BUILTIN\\Users\",\"Alias\",\"S-1-5-32-545\",\"Mandatory group\"\r\n\"BUILTIN\\Administrators\",\"Alias\",\"S-1-5-32-5440\",\"Mandatory group\"\r\n";
        assert!(!groups_include_administrators(standard));
        assert!(!groups_include_administrators(""));
    }

    #[test]
    fn a_brave_vpn_extension_is_removed_through_the_brave_policy_and_not_the_other_browsers() {
        let extensions = vec![
            extension("Brave", EDGE_VPN, true, true),
            extension("Chrome", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true, true),
        ];
        let plan = plan_removal(&extensions, "Brave", &FakeSettings(None)).unwrap();
        assert_eq!(plan.extensions, 1);
        let command = plan.command.expect("a command to write the policy");
        assert!(command.contains(r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave"));
        assert!(command.contains(EDGE_VPN));
        assert!(!command.contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    }

    #[test]
    #[ignore]
    fn live_a_fake_extension_is_written_to_the_edge_policy_and_cleaned_up() {
        let fake = "abcdefghijklmnopabcdefghijklmnop";
        let folder = policy_folder("Edge").unwrap();
        assert!(
            RealSettingsRegistry.extension_settings(folder).is_none(),
            "an extension policy already exists, refusing to touch it"
        );

        let extensions = vec![extension("Edge", fake, true, true)];
        let plan = plan_removal(&extensions, "Edge", &RealSettingsRegistry).unwrap();
        assert_eq!(plan.extensions, 1);
        let command = plan.command.expect("a command to write the policy");
        println!("elevated command: {command}");

        tauri::async_runtime::block_on(crate::run_elevated_command(command)).expect("the elevated write");
        let written = RealSettingsRegistry.extension_settings(folder);
        println!("policy now holds: {written:?}");

        let cleanup = format!(r"reg delete {POLICY_ROOT}\{folder} /v {SETTINGS_VALUE} /f");
        tauri::async_runtime::block_on(crate::run_elevated_command(cleanup)).expect("the elevated cleanup");
        let left = RealSettingsRegistry.extension_settings(folder);
        println!("policy after cleanup: {left:?}");

        assert_eq!(parsed(&written.unwrap()), json!({fake: {"installation_mode": "removed"}}));
        assert!(left.is_none());
    }

    #[test]
    #[ignore]
    fn live_this_user_admin_status_matches_whoami() {
        println!("current_user_is_admin = {}", current_user_is_admin());
    }
}
