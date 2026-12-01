//! Device identifiers for node-locked licenses.

use crate::{Error, Result};

/// Computes the machine code used by the Python SDK's `GetMachineCode(v=2)`.
/// On Windows this also matches .NET's `GetMachineCodePI(v: 2)`. On Linux and
/// macOS the .NET SDK uses different inputs. Keep an existing application's
/// machine-code source when migrating its registered devices.
pub fn get_machine_code() -> Result<String> {
    let seed = machine_seed()
        .filter(|s| !s.is_empty())
        .ok_or(Error::MachineCodeUnavailable)?;
    Ok(openssl::sha::sha256(seed.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(target_os = "linux")]
fn machine_seed() -> Option<String> {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    let mut seed = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok())
        .unwrap_or_default()
        .trim()
        .to_owned();
    // Use the same directory order and follow symlinks just like Python's os.stat.
    for path in ["/bin", "/etc", "/lib", "/root", "/sbin", "/usr", "/var"] {
        if let Ok(metadata) = fs::metadata(path) {
            seed.push_str(&metadata.ino().to_string());
        }
    }
    Some(seed)
}

#[cfg(target_os = "macos")]
fn machine_seed() -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/system_profiler")
        .arg("SPHardwareDataType")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    // Python hashes from the UUID label through the end of the hardware report.
    let report = String::from_utf8(output.stdout).ok()?;
    let start = report.find("UUID")?;
    Some(report[start..].trim().to_owned())
}

#[cfg(target_os = "windows")]
fn machine_seed() -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;

    let system = PathBuf::from(std::env::var_os("SystemRoot")?).join("System32");
    let read = |program: &str, args: &[&str]| {
        let output = Command::new(system.join(program))
            .args(args)
            .creation_flags(0x08000000) // CREATE_NO_WINDOW for desktop applications
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let value = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        (!value.is_empty()).then_some(value)
    };
    let uuid = read(
        r"WindowsPowerShell\v1.0\powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance -Class Win32_ComputerSystemProduct).UUID",
        ],
    );
    uuid.or_else(|| {
        let registry = read(
            "reg.exe",
            &[
                "query",
                r"HKLM\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
                "/reg:64",
            ],
        )?;
        let (_, value) = registry.split_once("REG_SZ")?;
        Some(value.trim().to_owned())
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn machine_seed() -> Option<String> {
    None
}
