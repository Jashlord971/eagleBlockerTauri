use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use crate::{dns_runtime, service, vpn_extensions};

pub const OP: &str = "admin";
const UNSAFE_IN_A_NAME: [char; 9] = ['"', '\'', '&', '|', '<', '>', '^', '%', '\n'];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "snake_case")]
pub enum Task {
    DnsOn { strict: bool, local_v4: bool, local_v6: bool },
    DnsOff,
    DnsSweep,
    StartupOn,
    StartupOff,
    RemoveExtensions { browser: String, ids: Vec<String> },
    TorOff,
    TorRestore,
}

pub trait Pc: Send + Sync {
    fn interface(&self) -> Result<String, String>;
    fn dns_shown(&self, interface: &str) -> Result<String, String>;
    fn hosts(&self) -> Option<String>;
    fn stage_hosts(&self, content: &str) -> Option<PathBuf>;
    fn extension_settings(&self, folder: &str) -> Option<String>;
    fn exe(&self) -> Result<String, String>;
    fn startup_leftovers(&self) -> (bool, bool);
    fn run(&self, command: &str) -> Result<(), String>;
}

pub struct RealPc {
    pub staging: PathBuf,
}

impl RealPc {
    pub fn for_service() -> RealPc {
        RealPc { staging: PathBuf::from(service::TRUSTED_DIR).join("hosts.staged") }
    }

    pub fn for_app() -> RealPc {
        RealPc { staging: std::env::temp_dir().join("eagleblocker_hosts_cleanup_tmp") }
    }
}

impl Pc for RealPc {
    fn interface(&self) -> Result<String, String> {
        crate::get_active_interface_name()
    }

    fn dns_shown(&self, interface: &str) -> Result<String, String> {
        crate::show_dns_servers("ipv4", interface)
    }

    fn hosts(&self) -> Option<String> {
        std::fs::read_to_string(crate::HOSTS_PATH).ok()
    }

    fn stage_hosts(&self, content: &str) -> Option<PathBuf> {
        std::fs::write(&self.staging, content).ok()?;
        Some(self.staging.clone())
    }

    fn extension_settings(&self, folder: &str) -> Option<String> {
        vpn_extensions::SettingsRegistry::extension_settings(&vpn_extensions::RealSettingsRegistry, folder)
    }

    fn exe(&self) -> Result<String, String> {
        std::env::current_exe().map(|exe| exe.to_string_lossy().to_string()).map_err(|e| e.to_string())
    }

    fn startup_leftovers(&self) -> (bool, bool) {
        let entry = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(crate::RUN_KEY)
            .and_then(|key| key.get_value::<String, _>(crate::RUN_VALUE_NAME))
            .is_ok();
        let task = crate::run_hidden_output("schtasks", &["/Query", "/TN", crate::TASK_NAME])
            .is_ok_and(|output| output.status.success());
        (entry, task)
    }

    fn run(&self, command: &str) -> Result<(), String> {
        let script = crate::command_script(command, false);
        let output = crate::run_hidden_output("powershell", &["-NoProfile", "-NonInteractive", "-Command", &script])
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!("the command failed with code {:?}: {}", output.status.code(), String::from_utf8_lossy(&output.stderr)))
        }
    }
}

fn unlocked(preferences: &Map<String, Value>, flag: &str) -> Result<(), String> {
    if preferences.get(flag).and_then(Value::as_bool).unwrap_or(false) {
        Ok(())
    } else {
        Err("that protection is locked".to_string())
    }
}

fn safe_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name.contains(UNSAFE_IN_A_NAME) {
        Err("the network adapter's name cannot be used safely".to_string())
    } else {
        Ok(name)
    }
}

fn hosts_cleanup(command: String, blocks: &Map<String, Value>, pc: &dyn Pc) -> String {
    let Some(current) = pc.hosts() else { return command };
    let user_blocked: HashSet<String> = blocks
        .get("blockedWebsites")
        .and_then(Value::as_array)
        .map(|sites| sites.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let updated = crate::remove_search_hosts(&current, &user_blocked);
    if updated.lines().eq(current.lines()) {
        return command;
    }
    crate::with_hosts_cleanup(command, pc.stage_hosts(&updated).as_deref())
}

fn recorded(before: Option<&Value>, key: &str) -> Vec<String> {
    crate::recorded_servers(before, key).into_iter().filter(|server| server.parse::<IpAddr>().is_ok()).collect()
}

pub fn command(
    task: &Task,
    preferences: &Map<String, Value>,
    blocks: &Map<String, Value>,
    pc: &dyn Pc,
) -> Result<Option<String>, String> {
    let policies = vpn_extensions::POLICY_ROOT;
    Ok(match task {
        Task::DnsOn { strict, local_v4, local_v6 } => {
            let interface = pc.interface()?;
            let interface = safe_name(&interface)?;
            let delay = service::delay_of(Some(preferences));
            if !strict && crate::lenient_needs_delay(preferences, &pc.dns_shown(interface)?, delay) {
                return Err("switching to the less strict level needs the delay first".to_string());
            }
            let local = dns_runtime::Local { v4: *local_v4, v6: *local_v6 };
            let (v4, v6) = dns_runtime::dns_servers(*strict, local);
            let servers: Vec<&str> = v4.iter().chain(v6.iter()).map(String::as_str).collect();
            let command = format!(
                "{} && {} && {}",
                crate::safe_dns_command(interface, *strict, local),
                crate::nrpt_command(&servers),
                crate::secure_dns_off_command(policies)
            );
            Some(hosts_cleanup(command, blocks, pc))
        }
        Task::DnsOff => {
            unlocked(preferences, crate::DNS_UNLOCKED)?;
            let before = preferences.get(crate::DNS_BEFORE);
            let interface = match before.and_then(|b| b.get("interface")).and_then(Value::as_str) {
                Some(name) => name.to_string(),
                None => pc.interface()?,
            };
            let interface = safe_name(&interface)?;
            let command = format!(
                "{} && {} && {} && {} && {}",
                crate::nrpt_command(&[]),
                crate::dns_command("ipv4", interface, &recorded(before, "servers")),
                crate::dns_command("ipv6", interface, &recorded(before, "servers6")),
                crate::filter_sweep_command(),
                crate::secure_dns_restore_command(policies)
            );
            Some(hosts_cleanup(command, blocks, pc))
        }
        Task::DnsSweep => {
            unlocked(preferences, crate::SETTINGS_UNLOCKED)?;
            if preferences.get(crate::PROTECTIVE_DNS_KEY).and_then(Value::as_bool).unwrap_or(false) {
                return Err("protective DNS is on".to_string());
            }
            let command = format!(
                "{} && {} && {}",
                crate::nrpt_command(&[]),
                crate::filter_sweep_command(),
                crate::secure_dns_restore_command(policies)
            );
            Some(hosts_cleanup(command, blocks, pc))
        }
        Task::StartupOn => Some(crate::startup_setup_command(&pc.exe()?)),
        Task::StartupOff => {
            unlocked(preferences, crate::WATCHDOG_UNLOCKED)?;
            let (entry, logon_task) = pc.startup_leftovers();
            crate::startup_cleanup_command(entry, logon_task)
        }
        Task::RemoveExtensions { browser, ids } => {
            let folder = vpn_extensions::policy_folder(browser).ok_or("that browser is not supported")?;
            let ids: Vec<String> = ids.iter().filter(|id| vpn_extensions::valid_extension_id(id)).cloned().collect();
            vpn_extensions::merged_settings(pc.extension_settings(folder).as_deref(), &ids)?
                .map(|settings| vpn_extensions::removal_command(policies, folder, &settings))
        }
        Task::TorOff => Some(crate::tor_off_command(policies)),
        Task::TorRestore => {
            unlocked(preferences, crate::SETTINGS_UNLOCKED)?;
            Some(crate::tor_restore_command(policies))
        }
    })
}

pub fn perform(
    task: &Task,
    preferences: &Map<String, Value>,
    blocks: &Map<String, Value>,
    pc: &dyn Pc,
) -> Result<(), String> {
    match command(task, preferences, blocks, pc)? {
        Some(command) => pc.run(&command),
        None => Ok(()),
    }
}

pub fn declined(error: String) -> String {
    if error.to_lowercase().contains("canceled") {
        "elevation-canceled-by-user".to_string()
    } else {
        error
    }
}

fn answered(reply: &Value) -> Result<(), String> {
    if reply.get("ok") == Some(&Value::Bool(true)) {
        return Ok(());
    }
    Err(match reply.get("error").and_then(Value::as_str) {
        Some("unknown file") => "restart the computer to update the Eagle Blocker service".to_string(),
        Some(error) => error.to_string(),
        None => "the Eagle Blocker service did not say why it failed".to_string(),
    })
}

fn ask_service(task: &Task) -> Result<(), String> {
    let request = serde_json::json!({ "op": OP, "task": task });
    answered(&service::request_at(service::PIPE_NAME, &request).map_err(|e| e.to_string())?)
}

pub fn one_command(
    tasks: &[Task],
    preferences: &Map<String, Value>,
    blocks: &Map<String, Value>,
    pc: &dyn Pc,
) -> Result<Option<String>, String> {
    let mut commands = Vec::new();
    for task in tasks {
        commands.extend(command(task, preferences, blocks, pc)?);
    }
    Ok((!commands.is_empty()).then(|| commands.join(" && ")))
}

pub async fn run(task: Task, app_handle: &tauri::AppHandle) -> Result<(), String> {
    run_together(vec![task], app_handle).await
}

pub async fn run_together(tasks: Vec<Task>, app_handle: &tauri::AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let preferences_path = crate::get_preferences_path(app_handle)?;
    let blocks_path = crate::get_app_file_path(app_handle, "blockData.json")?;
    if !service::protected_install_path(&exe) {
        let preferences = crate::read_json_map(&preferences_path)?;
        let blocks = crate::read_json_map(&blocks_path)?;
        return match one_command(&tasks, &preferences, &blocks, &RealPc::for_app())? {
            Some(command) => crate::run_elevated_command(command).await.map_err(declined),
            None => Ok(()),
        };
    }
    tauri::async_runtime::spawn_blocking(move || {
        crate::bring_service_up(&exe).map_err(declined)?;
        for file in [preferences_path, blocks_path] {
            crate::write_json_map(&file, &crate::read_json_map(&file)?)?;
        }
        tasks.iter().try_for_each(ask_service)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
pub struct Untouchable;

#[cfg(test)]
impl Pc for Untouchable {
    fn interface(&self) -> Result<String, String> {
        Err("tests must not read the adapters".to_string())
    }
    fn dns_shown(&self, _: &str) -> Result<String, String> {
        Err("tests must not read the adapters".to_string())
    }
    fn hosts(&self) -> Option<String> {
        None
    }
    fn stage_hosts(&self, _: &str) -> Option<PathBuf> {
        None
    }
    fn extension_settings(&self, _: &str) -> Option<String> {
        None
    }
    fn exe(&self) -> Result<String, String> {
        Err("tests must not read the program path".to_string())
    }
    fn startup_leftovers(&self) -> (bool, bool) {
        (false, false)
    }
    fn run(&self, _: &str) -> Result<(), String> {
        Err("tests must not run commands".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct FakePc {
        interface: &'static str,
        hosts: Option<&'static str>,
    }

    impl Default for FakePc {
        fn default() -> Self {
            FakePc { interface: "Wi-Fi", hosts: None }
        }
    }

    impl Pc for FakePc {
        fn interface(&self) -> Result<String, String> {
            Ok(self.interface.to_string())
        }
        fn dns_shown(&self, _: &str) -> Result<String, String> {
            Ok(crate::STRICT_DNS.join(" "))
        }
        fn hosts(&self) -> Option<String> {
            self.hosts.map(str::to_string)
        }
        fn stage_hosts(&self, _: &str) -> Option<PathBuf> {
            Some(PathBuf::from(r"C:\staged"))
        }
        fn extension_settings(&self, _: &str) -> Option<String> {
            None
        }
        fn exe(&self) -> Result<String, String> {
            Ok(r"C:\Program Files\EagleBlocker\eagleblocker.exe".to_string())
        }
        fn startup_leftovers(&self) -> (bool, bool) {
            (true, false)
        }
        fn run(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn built(task: Task, preferences: Value) -> Result<Option<String>, String> {
        command(&task, &map(preferences), &Map::new(), &FakePc::default())
    }

    #[test]
    fn dns_and_tor_share_one_command_so_windows_asks_once() {
        let dns = Task::DnsOn { strict: true, local_v4: true, local_v6: true };
        let alone = built(dns.clone(), json!({})).unwrap().unwrap();
        let tor = built(Task::TorOff, json!({})).unwrap().unwrap();
        let both = one_command(&[dns, Task::TorOff], &Map::new(), &Map::new(), &FakePc::default()).unwrap().unwrap();
        assert_eq!(both, format!("{alone} && {tor}"));
        assert_eq!(one_command(&[], &Map::new(), &Map::new(), &FakePc::default()), Ok(None));
    }

    #[test]
    fn a_leftover_filter_is_swept_only_when_protective_dns_is_not_on() {
        let swept = built(Task::DnsSweep, json!({ crate::SETTINGS_UNLOCKED: true })).unwrap().unwrap();
        assert!(swept.contains("Remove-DnsClientNrptRule") && swept.contains("-ResetServerAddresses"));
        assert!(!swept.contains("netsh"));
        let on = json!({ crate::SETTINGS_UNLOCKED: true, crate::PROTECTIVE_DNS_KEY: true });
        assert!(built(Task::DnsSweep, on).is_err());
    }

    #[test]
    fn a_locked_protection_cannot_be_turned_off() {
        for (task, flag) in [
            (Task::DnsSweep, crate::SETTINGS_UNLOCKED),
            (Task::DnsOff, crate::DNS_UNLOCKED),
            (Task::StartupOff, crate::WATCHDOG_UNLOCKED),
            (Task::TorRestore, crate::SETTINGS_UNLOCKED),
        ] {
            assert!(built(task.clone(), json!({})).is_err(), "{task:?}");
            assert!(built(task.clone(), json!({ flag: true })).unwrap().is_some(), "{task:?}");
        }
    }

    #[test]
    fn the_less_strict_level_waits_for_the_delay() {
        let lenient = Task::DnsOn { strict: false, local_v4: true, local_v6: true };
        let on = json!({ crate::PROTECTIVE_DNS_KEY: true, crate::DNS_STRICT: true });
        assert!(built(lenient.clone(), on.clone()).is_err());
        let mut waited = on;
        waited[crate::DNS_LENIENT_UNLOCKED] = json!(true);
        assert!(built(lenient, waited).is_ok());
    }

    #[test]
    fn turning_dns_off_puts_back_what_was_there() {
        let preferences = json!({
            crate::DNS_UNLOCKED: true,
            crate::DNS_BEFORE: { "interface": "Ethernet", "servers": ["9.9.9.9", "x & calc"] }
        });
        let command = built(Task::DnsOff, preferences).unwrap().unwrap();
        assert!(command.contains(r#"netsh interface ipv4 set dns name="Ethernet" static 9.9.9.9"#));
        assert!(!command.contains("calc"));
    }

    #[test]
    fn an_adapter_name_that_could_add_a_command_is_refused() {
        let preferences = map(json!({ crate::DNS_UNLOCKED: true, crate::DNS_BEFORE: { "interface": "a\" & calc & \"" } }));
        assert!(command(&Task::DnsOff, &preferences, &Map::new(), &FakePc::default()).is_err());
        let pc = FakePc { interface: "a & calc", ..FakePc::default() };
        let on = Task::DnsOn { strict: true, local_v4: true, local_v6: true };
        assert!(command(&on, &Map::new(), &Map::new(), &pc).is_err());
    }

    #[test]
    fn old_search_entries_are_cleaned_from_the_hosts_file_with_the_dns_change() {
        let pc = FakePc { hosts: Some("216.239.38.120 www.google.com\n"), ..FakePc::default() };
        let on = Task::DnsOn { strict: true, local_v4: true, local_v6: true };
        assert!(command(&on, &Map::new(), &Map::new(), &pc).unwrap().unwrap().contains(r"C:\staged"));
    }

    #[test]
    fn only_real_extension_ids_are_removed() {
        let id = "dalhgafbhpdolibignjckpmiejgfddjp";
        let task = Task::RemoveExtensions { browser: "Edge".to_string(), ids: vec![id.to_string(), "x & calc".to_string()] };
        let command = built(task, json!({})).unwrap().unwrap();
        assert!(command.contains(id) && !command.contains("calc"));
        let other = Task::RemoveExtensions { browser: "Firefox".to_string(), ids: vec![id.to_string()] };
        assert!(built(other, json!({})).is_err());
    }

    #[test]
    fn a_refused_or_outdated_service_says_so() {
        assert!(answered(&json!({ "ok": true })).is_ok());
        assert_eq!(answered(&json!({ "ok": false, "error": "that protection is locked" })).unwrap_err(), "that protection is locked");
        assert!(answered(&json!({ "ok": false, "error": "unknown file" })).unwrap_err().contains("restart"));
        assert_eq!(declined("The operation was canceled by the user.".to_string()), "elevation-canceled-by-user");
    }

    #[test]
    fn a_task_survives_the_trip_to_the_service() {
        let task = Task::DnsOn { strict: true, local_v4: true, local_v6: false };
        let sent = serde_json::to_value(&task).unwrap();
        assert_eq!(serde_json::from_value::<Task>(sent).unwrap(), task);
        assert!(serde_json::from_value::<Task>(json!({ "name": "run", "command": "calc" })).is_err());
    }
}
