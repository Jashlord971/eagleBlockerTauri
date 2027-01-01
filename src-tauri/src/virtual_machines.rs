use std::collections::HashSet;

const PROGRAMS: [(&str, &str); 12] = [
    ("VirtualBox", "virtualbox.exe"),
    ("VirtualBox", "virtualboxvm.exe"),
    ("VirtualBox", "vboxheadless.exe"),
    ("VMware Workstation", "vmware.exe"),
    ("VMware Player", "vmplayer.exe"),
    ("VMware virtual machine", "vmware-vmx.exe"),
    ("Hyper-V virtual machine", "vmconnect.exe"),
    ("Windows Sandbox", "windowssandbox.exe"),
    ("Windows Sandbox", "windowssandboxclient.exe"),
    ("Windows Sandbox", "windowssandboxremotesession.exe"),
    ("QEMU", "qemu-system-x86_64.exe"),
    ("QEMU", "qemu-system-x86_64w.exe"),
];

pub fn find(running: &HashSet<String>) -> Option<(&'static str, &'static str)> {
    PROGRAMS
        .into_iter()
        .find(|(_, process)| running.iter().any(|name| name.eq_ignore_ascii_case(process)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_running_virtual_machine_program_is_found_whatever_its_case() {
        assert_eq!(find(&running(&["VirtualBoxVM.exe"])), Some(("VirtualBox", "virtualboxvm.exe")));
        assert_eq!(find(&running(&["chrome.exe", "vmconnect.exe"])), Some(("Hyper-V virtual machine", "vmconnect.exe")));
        assert_eq!(find(&running(&["WindowsSandboxClient.exe"])).map(|found| found.0), Some("Windows Sandbox"));
    }

    #[test]
    fn other_programs_are_left_alone() {
        assert_eq!(find(&running(&["chrome.exe", "wsl.exe", "vmwp.exe", "vmms.exe", "notvmware.exe"])), None);
        assert_eq!(find(&HashSet::new()), None);
    }
}
