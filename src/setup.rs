use crate::fs_util::{
    ensure_dir, ensure_regular, is_plain_path, write_bytes_atomic, write_text_atomic,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const START_MARKER: &str = "# >>> dyrust setup >>>";
const END_MARKER: &str = "# <<< dyrust setup <<<";
#[cfg(any(windows, test))]
const SCHEDULE_TASK_NAME: &str = "DyRustAutoMaintenance";
const BASH_HOOK: &str = r#"cargo() {
    case "${1-}" in
        build|test|check|run|bench|clippy|doc|clean|nextest|hack|zigbuild|miri|expand|+*|--offline|--locked|--frozen|-q|--quiet|-v|-vv|--verbose|--color|--color=*) command dyrust cargo "$@" ;;
        *) command cargo "$@" ;;
    esac
}"#;
const FISH_HOOK: &str = r#"function cargo --wraps cargo
    if test (count $argv) -gt 0
        switch $argv[1]
            case build test check run bench clippy doc clean nextest hack zigbuild miri expand '+*' --offline --locked --frozen -q --quiet -v -vv --verbose --color '--color=*'
                command dyrust cargo $argv
                return $status
        end
    end
    command cargo $argv
end"#;
const NUSHELL_HOOK: &str = r#"def --wrapped cargo [...args] {
    ^dyrust cargo ...$args
}"#;

#[cfg(any(windows, target_os = "macos", test))]
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn reject_control_chars(label: &str, text: &str) -> Result<()> {
    ensure!(
        !text.chars().any(char::is_control),
        "{label} must not contain control characters or newlines"
    );
    Ok(())
}

fn configured_storage_dir() -> Result<Option<String>> {
    let Some(raw) = std::env::var_os("DYRUST_STORAGE_DIR").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(&raw);
    ensure!(path.is_absolute(), "DYRUST_STORAGE_DIR must be absolute");
    let text = raw
        .to_str()
        .context("DYRUST_STORAGE_DIR must be valid UTF-8")?;
    ensure!(
        !text.contains('"'),
        "DYRUST_STORAGE_DIR must not contain double quotes"
    );
    reject_control_chars("DYRUST_STORAGE_DIR", text)?;
    Ok(Some(text.to_owned()))
}

#[cfg(any(windows, test))]
fn windows_quote_arg(arg: &str) -> String {
    let trailing = arg.bytes().rev().take_while(|&b| b == b'\\').count();
    let mut out = String::with_capacity(arg.len() + trailing + 2);
    out.push('"');
    out.push_str(arg);
    for _ in 0..trailing {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(any(windows, test))]
fn encode_windows_task_xml_utf16le(xml: &str) -> Vec<u8> {
    let utf16_xml = xml.replacen("encoding=\"UTF-8\"", "encoding=\"UTF-16\"", 1);
    let mut bytes = Vec::with_capacity(2 + utf16_xml.len() * 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in utf16_xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

#[cfg(any(windows, test))]
fn windows_task_xml(exe: &Path, storage_dir: Option<&str>) -> Result<String> {
    let exe_str = exe.to_string_lossy();
    reject_control_chars("executable path", &exe_str)?;
    let exe_esc = xml_escape(&exe_str);
    let args_esc = match storage_dir {
        Some(dir) => {
            reject_control_chars("DYRUST_STORAGE_DIR", dir)?;
            format!(
                "prune --apply --if-enabled --storage-dir {}",
                xml_escape(&windows_quote_arg(dir))
            )
        }
        None => "prune --apply --if-enabled".to_owned(),
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{SCHEDULE_TASK_NAME}</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2025-01-01T03:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe_esc}</Command>
      <Arguments>{args_esc}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    ))
}

#[cfg(any(target_os = "linux", test))]
fn systemd_escape_env(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
}

#[cfg(any(target_os = "linux", test))]
fn systemd_escape_exec(input: &str) -> String {
    systemd_escape_env(input).replace('$', "$$")
}

#[cfg(any(target_os = "linux", test))]
fn systemd_service_unit(exe: &Path, storage_dir: Option<&str>) -> Result<String> {
    let exe_raw = exe.to_string_lossy();
    reject_control_chars("executable path", &exe_raw)?;
    let exe_str = systemd_escape_exec(&exe_raw);
    let env_line = match storage_dir {
        Some(dir) => {
            reject_control_chars("DYRUST_STORAGE_DIR", dir)?;
            format!(
                "Environment=\"DYRUST_STORAGE_DIR={}\"\n",
                systemd_escape_env(dir)
            )
        }
        None => String::new(),
    };
    Ok(format!(
        "[Unit]\nDescription=DyRust automated storage maintenance\n\n[Service]\nType=oneshot\n{env_line}ExecStart=\"{exe_str}\" prune --apply --if-enabled\nNice=10\n"
    ))
}

#[cfg(any(target_os = "linux", test))]
fn systemd_timer_unit() -> &'static str {
    "[Unit]\nDescription=Daily DyRust storage maintenance\n\n[Timer]\nOnCalendar=daily\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
}

#[cfg(any(target_os = "macos", test))]
fn macos_launch_agent_plist(exe: &Path, storage_dir: Option<&str>) -> Result<String> {
    let exe_str = exe.to_string_lossy();
    reject_control_chars("executable path", &exe_str)?;
    let exe_esc = xml_escape(&exe_str);
    let env_block = match storage_dir {
        Some(dir) => {
            reject_control_chars("DYRUST_STORAGE_DIR", dir)?;
            format!(
                "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>DYRUST_STORAGE_DIR</key>\n    <string>{}</string>\n  </dict>\n",
                xml_escape(dir)
            )
        }
        None => String::new(),
    };
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.noxellab.dyrust.maintenance</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe_esc}</string>
    <string>prune</string>
    <string>--apply</string>
    <string>--if-enabled</string>
  </array>
{env_block}  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>3</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
</dict>
</plist>
"#
    ))
}

fn print_schedule_preview(exe: &Path, storage_dir: Option<&str>) -> Result<i32> {
    #[cfg(windows)]
    {
        print!("{}", windows_task_xml(exe, storage_dir)?);
    }
    #[cfg(target_os = "macos")]
    {
        print!("{}", macos_launch_agent_plist(exe, storage_dir)?);
    }
    #[cfg(target_os = "linux")]
    {
        println!(
            "# dyrust-maintenance.service\n{}\n# dyrust-maintenance.timer\n{}",
            systemd_service_unit(exe, storage_dir)?,
            systemd_timer_unit()
        );
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (exe, storage_dir);
        bail!("scheduled maintenance is only supported on Windows, Linux, and macOS");
    }
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    Ok(0)
}

#[cfg(windows)]
fn run_schedule_windows(
    exe: &Path,
    storage_dir: Option<&str>,
    install: bool,
    path: Option<PathBuf>,
) -> Result<i32> {
    if let Some(dest) = path {
        if install {
            ensure_parent(&dest)?;
            let xml = windows_task_xml(exe, storage_dir)?;
            write_bytes_atomic(&dest, &encode_windows_task_xml_utf16le(&xml))?;
            println!("Wrote scheduled task XML to {}", dest.display());
        } else {
            let Some((existing, _)) = read_existing_text(&dest)? else {
                println!("Not installed in {}", dest.display());
                return Ok(0);
            };
            ensure!(
                existing.contains(SCHEDULE_TASK_NAME),
                "file does not look like a dyrust schedule definition: {}",
                dest.display()
            );
            fs::remove_file(&dest)?;
            println!("Removed scheduled task XML from {}", dest.display());
        }
        return Ok(0);
    }
    if install {
        let xml = windows_task_xml(exe, storage_dir)?;
        let mut tmp = tempfile::Builder::new()
            .prefix("dyrust-task-")
            .suffix(".xml")
            .tempfile()?;
        std::io::Write::write_all(&mut tmp, &encode_windows_task_xml_utf16le(&xml))?;
        std::io::Write::flush(&mut tmp)?;
        let status = std::process::Command::new("schtasks")
            .args(["/Create", "/F", "/TN", SCHEDULE_TASK_NAME, "/XML"])
            .arg(tmp.path())
            .status()?;
        ensure!(status.success(), "schtasks /Create failed");
        println!("Installed scheduled task {SCHEDULE_TASK_NAME}");
    } else {
        let exists = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", SCHEDULE_TASK_NAME])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?
            .success();
        if !exists {
            println!("Not installed ({SCHEDULE_TASK_NAME})");
            return Ok(0);
        }
        let status = std::process::Command::new("schtasks")
            .args(["/Delete", "/F", "/TN", SCHEDULE_TASK_NAME])
            .status()?;
        ensure!(status.success(), "schtasks /Delete failed");
        println!("Removed scheduled task {SCHEDULE_TASK_NAME}");
    }
    Ok(0)
}

#[cfg(target_os = "macos")]
fn run_schedule_macos(
    exe: &Path,
    storage_dir: Option<&str>,
    install: bool,
    path: Option<PathBuf>,
) -> Result<i32> {
    let custom = path.is_some();
    let dest = match path {
        Some(p) => p,
        None => std::env::home_dir()
            .context("missing home directory")?
            .join("Library/LaunchAgents/dev.noxellab.dyrust.maintenance.plist"),
    };
    if install {
        ensure_parent(&dest)?;
        write_text_atomic(&dest, &macos_launch_agent_plist(exe, storage_dir)?)?;
        if !custom {
            let _ = std::process::Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&dest)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let status = std::process::Command::new("launchctl")
                .args(["load", "-w"])
                .arg(&dest)
                .status()?;
            ensure!(status.success(), "launchctl load failed");
        }
        println!("Installed LaunchAgent in {}", dest.display());
    } else {
        let Some((existing, _)) = read_existing_text(&dest)? else {
            println!("Not installed in {}", dest.display());
            return Ok(0);
        };
        ensure!(
            existing.contains("dev.noxellab.dyrust.maintenance"),
            "file does not look like a dyrust LaunchAgent: {}",
            dest.display()
        );
        if !custom {
            match std::process::Command::new("launchctl")
                .args(["unload", "-w"])
                .arg(&dest)
                .status()
            {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    eprintln!("dyrust: warning: launchctl unload exited with {status}");
                }
                Err(err) => {
                    eprintln!("dyrust: warning: launchctl unload failed: {err}");
                }
            }
        }
        fs::remove_file(&dest)?;
        println!("Removed LaunchAgent from {}", dest.display());
    }
    Ok(0)
}

#[cfg(target_os = "linux")]
fn run_schedule_linux(
    exe: &Path,
    storage_dir: Option<&str>,
    install: bool,
    path: Option<PathBuf>,
) -> Result<i32> {
    let custom = path.is_some();
    let dir = match path {
        Some(p) => p,
        None => {
            if let Some(xdg) =
                std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute())
            {
                PathBuf::from(xdg).join("systemd/user")
            } else {
                std::env::home_dir()
                    .context("missing home directory")?
                    .join(".config/systemd/user")
            }
        }
    };
    let service = dir.join("dyrust-maintenance.service");
    let timer = dir.join("dyrust-maintenance.timer");
    if install {
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
        }
        ensure_dir(&dir)?;
        write_text_atomic(&service, &systemd_service_unit(exe, storage_dir)?)?;
        write_text_atomic(&timer, systemd_timer_unit())?;
        if !custom {
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
            let status = std::process::Command::new("systemctl")
                .args(["--user", "enable", "--now", "dyrust-maintenance.timer"])
                .status()?;
            ensure!(status.success(), "systemctl --user enable failed");
        }
        println!("Installed systemd user timer in {}", dir.display());
    } else {
        let mut owned = Vec::new();
        for f in [&timer, &service] {
            if let Some((existing, _)) = read_existing_text(f)? {
                ensure!(
                    existing.contains("DyRust"),
                    "file does not look like a dyrust systemd unit: {}",
                    f.display()
                );
                owned.push(f);
            }
        }
        if !owned.is_empty() && !custom {
            match std::process::Command::new("systemctl")
                .args(["--user", "disable", "--now", "dyrust-maintenance.timer"])
                .status()
            {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    eprintln!("dyrust: warning: systemctl --user disable exited with {status}");
                }
                Err(err) => {
                    eprintln!("dyrust: warning: systemctl --user disable failed: {err}");
                }
            }
        }
        let removed = !owned.is_empty();
        for f in owned {
            fs::remove_file(f)?;
        }
        if removed && !custom {
            match std::process::Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status()
            {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    eprintln!(
                        "dyrust: warning: systemctl --user daemon-reload exited with {status}"
                    );
                }
                Err(err) => {
                    eprintln!("dyrust: warning: systemctl --user daemon-reload failed: {err}");
                }
            }
        }
        if removed {
            println!("Removed systemd user timer from {}", dir.display());
        } else {
            println!("Not installed in {}", dir.display());
        }
    }
    Ok(0)
}

fn run_schedule(install: bool, uninstall: bool, path: Option<PathBuf>) -> Result<i32> {
    let exe = std::env::current_exe()?;
    ensure_regular(&exe)?;
    let storage_dir = configured_storage_dir()?;
    if !install && !uninstall {
        return print_schedule_preview(&exe, storage_dir.as_deref());
    }
    #[cfg(windows)]
    {
        run_schedule_windows(&exe, storage_dir.as_deref(), install, path)
    }
    #[cfg(target_os = "macos")]
    {
        run_schedule_macos(&exe, storage_dir.as_deref(), install, path)
    }
    #[cfg(target_os = "linux")]
    {
        run_schedule_linux(&exe, storage_dir.as_deref(), install, path)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (install, uninstall, path);
        bail!("scheduled maintenance is only supported on Windows, Linux, and macOS")
    }
}

fn ide_override_command(exe: &Path) -> Value {
    json!([
        exe,
        "check",
        "--workspace",
        "--all-targets",
        "--message-format=json"
    ])
}

fn ide_snippet(exe: &Path) -> Value {
    let override_cmd = ide_override_command(exe);
    json!({
        "rust-analyzer.check.overrideCommand": override_cmd,
        "rust-analyzer.cargo.buildScripts.overrideCommand": override_cmd,
        "rust-analyzer.cargo.extraEnv": { "DYRUST_STORAGE_SLOT": "rust-analyzer" }
    })
}

fn is_dyrust_override(value: &Value) -> bool {
    value
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .and_then(|cmd| Path::new(cmd).file_stem())
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("dyrust"))
}

#[cfg(windows)]
fn windows_documents_dir() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    const FOLDERID_DOCUMENTS: Guid = Guid {
        data1: 0xFDD3_9AD0,
        data2: 0x238F,
        data3: 0x46AF,
        data4: [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
    };
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut std::ffi::c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(pv: *const std::ffi::c_void);
    }
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: FOLDERID_DOCUMENTS is valid static memory and raw receives an OLE-allocated NUL-terminated UTF-16 string.
    let hr = unsafe {
        SHGetKnownFolderPath(
            std::ptr::from_ref(&FOLDERID_DOCUMENTS),
            0,
            std::ptr::null_mut(),
            &mut raw,
        )
    };
    if raw.is_null() {
        return None;
    }
    let result = if hr >= 0 {
        let mut len = 0usize;
        // SAFETY: SHGetKnownFolderPath succeeded and returns a valid NUL-terminated wide string.
        unsafe {
            while *raw.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(raw, len);
            Some(PathBuf::from(std::ffi::OsString::from_wide(slice)))
        }
    } else {
        None
    };
    // SAFETY: raw was allocated by SHGetKnownFolderPath and must be freed with CoTaskMemFree.
    unsafe {
        CoTaskMemFree(raw.cast());
    }
    result
}

#[cfg(any(windows, test))]
fn powershell_profile_candidates_in(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(roots.len() * 2);
    for docs in roots {
        out.push(
            docs.join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
        out.push(
            docs.join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
    }
    out
}

#[cfg(any(windows, test))]
fn select_powershell_profile_in(roots: &[PathBuf]) -> Option<PathBuf> {
    let primary = roots.first()?;
    let candidates = powershell_profile_candidates_in(roots);
    if let Some((installed, _)) = find_installed_profile(&candidates) {
        return Some(installed);
    }
    if let Some(existing) = candidates.into_iter().find(|p| p.exists()) {
        return Some(existing);
    }
    if !primary.join("PowerShell").exists()
        && !primary.join("WindowsPowerShell").exists()
        && let Some(od_dir) = roots.iter().skip(1).find_map(|docs| {
            ["PowerShell", "WindowsPowerShell"]
                .into_iter()
                .find(|sub| docs.join(sub).exists())
                .map(|sub| docs.join(sub).join("Microsoft.PowerShell_profile.ps1"))
        })
    {
        return Some(od_dir);
    }
    if !primary.exists()
        && let Some(od) = roots.iter().skip(1).find(|p| p.exists())
    {
        return Some(
            od.join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        );
    }
    Some(
        primary
            .join("PowerShell")
            .join("Microsoft.PowerShell_profile.ps1"),
    )
}

#[cfg(windows)]
fn powershell_profile_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(known) = windows_documents_dir() {
        roots.push(known);
    }
    let home_docs = home.join("Documents");
    if !roots.contains(&home_docs) {
        roots.push(home_docs);
    }
    for key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Some(base) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let cand = PathBuf::from(base).join("Documents");
            if !roots.contains(&cand) {
                roots.push(cand);
            }
        }
    }
    roots
}

fn expected_shell_snippet(target: &str) -> &'static str {
    match target {
        "powershell" => include_str!("shell.ps1"),
        "fish" => FISH_HOOK,
        "nushell" => NUSHELL_HOOK,
        _ => BASH_HOOK,
    }
}

fn is_shell_hook_outdated(text: &str, target: &str) -> bool {
    let Ok(Some((start, end))) = marker_range(text) else {
        return true;
    };
    let installed = text[start..end]
        .replace("\r\n", "\n")
        .trim_end_matches('\n')
        .to_owned();
    let expected = format!(
        "{START_MARKER}\n{}\n{END_MARKER}",
        expected_shell_snippet(target)
            .replace("\r\n", "\n")
            .trim_end()
    );
    installed != expected
}

fn find_installed_profile(candidates: &[PathBuf]) -> Option<(PathBuf, String)> {
    candidates.iter().find_map(|path| {
        read_existing_text(path)
            .ok()
            .flatten()
            .and_then(|(text, _)| {
                (text.contains(START_MARKER) && text.contains(END_MARKER))
                    .then(|| (path.clone(), text))
            })
    })
}

fn default_shell_path(target: &str) -> Result<PathBuf> {
    let home = std::env::home_dir().context("missing home directory")?;
    match target {
        "bash" => Ok(home.join(".bashrc")),
        "zsh" => {
            if let Some(zdot) = std::env::var_os("ZDOTDIR").filter(|v| !v.is_empty()) {
                Ok(PathBuf::from(zdot).join(".zshrc"))
            } else {
                Ok(home.join(".zshrc"))
            }
        }
        "fish" => {
            if let Some(xdg) =
                std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute())
            {
                Ok(PathBuf::from(xdg).join("fish/config.fish"))
            } else {
                Ok(home.join(".config/fish/config.fish"))
            }
        }
        "nushell" => {
            #[cfg(windows)]
            {
                let appdata = std::env::var_os("APPDATA").context("missing APPDATA")?;
                Ok(PathBuf::from(appdata).join("nushell").join("config.nu"))
            }
            #[cfg(target_os = "macos")]
            {
                Ok(home
                    .join("Library")
                    .join("Application Support")
                    .join("nushell")
                    .join("config.nu"))
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                if let Some(xdg) =
                    std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute())
                {
                    Ok(PathBuf::from(xdg).join("nushell").join("config.nu"))
                } else {
                    Ok(home.join(".config").join("nushell").join("config.nu"))
                }
            }
        }
        "powershell" => {
            #[cfg(windows)]
            {
                let roots = powershell_profile_roots(&home);
                select_powershell_profile_in(&roots).context("missing powershell profile root")
            }
            #[cfg(not(windows))]
            {
                Ok(home
                    .join(".config")
                    .join("powershell")
                    .join("Microsoft.PowerShell_profile.ps1"))
            }
        }
        _ => bail!("unsupported shell target: {target}"),
    }
}

fn default_ide_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let appdata = std::env::var_os("APPDATA").context("missing APPDATA")?;
        Ok(PathBuf::from(appdata)
            .join("Code")
            .join("User")
            .join("settings.json"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::home_dir().context("missing home directory")?;
        Ok(home
            .join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("settings.json"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = std::env::home_dir().context("missing home directory")?;
        Ok(home
            .join(".config")
            .join("Code")
            .join("User")
            .join("settings.json"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
}

fn write_encoded_text_atomic(path: &Path, content: &str, enc: TextEncoding) -> Result<()> {
    match enc {
        TextEncoding::Utf8 => write_text_atomic(path, content),
        TextEncoding::Utf8Bom => {
            let mut bytes = Vec::with_capacity(3 + content.len());
            bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            bytes.extend_from_slice(content.as_bytes());
            write_bytes_atomic(path, &bytes)
        }
        TextEncoding::Utf16LeBom => {
            let mut bytes = Vec::with_capacity(2 + content.len() * 2);
            bytes.extend_from_slice(&[0xFF, 0xFE]);
            for unit in content.encode_utf16() {
                bytes.extend_from_slice(&unit.to_le_bytes());
            }
            write_bytes_atomic(path, &bytes)
        }
    }
}

fn read_existing_text(path: &Path) -> Result<Option<(String, TextEncoding)>> {
    match path.symlink_metadata() {
        Ok(m) => {
            ensure!(
                is_plain_path(path, &m) && m.is_file(),
                "unsafe config file: {}",
                path.display()
            );
            let mut file = crate::fs_util::open_regular_read(path)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
                let (chunks, rem) = rest.as_chunks::<2>();
                ensure!(rem.is_empty(), "invalid UTF-16LE file: {}", path.display());
                let units: Vec<u16> = chunks.iter().copied().map(u16::from_le_bytes).collect();
                let buf = String::from_utf16(&units)
                    .with_context(|| format!("invalid UTF-16LE file: {}", path.display()))?;
                Ok(Some((buf, TextEncoding::Utf16LeBom)))
            } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
                let buf = String::from_utf8(rest.to_vec())
                    .with_context(|| format!("invalid UTF-8 file: {}", path.display()))?;
                Ok(Some((buf, TextEncoding::Utf8Bom)))
            } else {
                let buf = String::from_utf8(bytes)
                    .with_context(|| format!("invalid UTF-8 file: {}", path.display()))?;
                Ok(Some((buf, TextEncoding::Utf8)))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn ensure_parent(path: &Path) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    ensure_dir(parent)
}

fn marker_range(text: &str) -> Result<Option<(usize, usize)>> {
    let mut start = None;
    let mut end = None;
    let mut offset = 0usize;
    for chunk in text.split_inclusive('\n') {
        let line = chunk.trim_end_matches('\n').trim_end_matches('\r');
        if line == START_MARKER {
            ensure!(start.is_none(), "duplicate dyrust setup markers");
            start = Some(offset);
        } else if line == END_MARKER {
            ensure!(end.is_none(), "duplicate dyrust setup markers");
            end = Some(offset + chunk.len());
        }
        offset += chunk.len();
    }
    match (start, end) {
        (None, None) => Ok(None),
        (Some(s), Some(e)) if s < e => Ok(Some((s, e))),
        _ => bail!("corrupted dyrust setup markers; fix manually before retrying"),
    }
}

fn install_shell_text(existing: &str, snippet: &str) -> Result<String> {
    let block = format!("{START_MARKER}\n{}\n{END_MARKER}\n", snippet.trim_end());
    if let Some((start, end)) = marker_range(existing)? {
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..start]);
        out.push_str(&block);
        out.push_str(&existing[end..]);
        Ok(out)
    } else if existing.is_empty() {
        Ok(block)
    } else {
        let mut out = existing.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(&block);
        Ok(out)
    }
}

fn uninstall_shell_text(existing: &str) -> Result<Option<String>> {
    let Some((start, end)) = marker_range(existing)? else {
        return Ok(None);
    };
    let mut prefix = &existing[..start];
    if let Some(stripped) = prefix.strip_suffix("\r\n\r\n") {
        prefix = &prefix[..stripped.len() + 2];
    } else if let Some(stripped) = prefix.strip_suffix("\n\n") {
        prefix = &prefix[..stripped.len() + 1];
    }
    let mut out = String::with_capacity(existing.len());
    out.push_str(prefix);
    out.push_str(&existing[end..]);
    Ok(Some(out))
}

pub(crate) fn strip_jsonc(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escape = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            let next_start = next_utf8_boundary(raw, i);
            out.push_str(&raw[i..next_start]);
            if escape {
                escape = false;
            } else if ch == b'\\' {
                escape = true;
            } else if ch == b'"' {
                in_string = false;
            }
            i = next_start;
            continue;
        }
        if ch == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            ensure!(closed, "unterminated block comment in settings.json");
        } else if ch == b',' {
            let mut look = i + 1;
            while look < bytes.len() {
                let lb = bytes[look];
                if lb.is_ascii_whitespace() {
                    look += 1;
                } else if lb == b'/' && look + 1 < bytes.len() && bytes[look + 1] == b'/' {
                    look += 2;
                    while look < bytes.len() && bytes[look] != b'\n' {
                        look += 1;
                    }
                } else if lb == b'/' && look + 1 < bytes.len() && bytes[look + 1] == b'*' {
                    look += 2;
                    let mut closed = false;
                    while look + 1 < bytes.len() {
                        if bytes[look] == b'*' && bytes[look + 1] == b'/' {
                            look += 2;
                            closed = true;
                            break;
                        }
                        look += 1;
                    }
                    ensure!(closed, "unterminated block comment in settings.json");
                } else {
                    break;
                }
            }
            if !(look < bytes.len() && matches!(bytes[look], b'}' | b']')) {
                out.push(',');
            }
            i += 1;
        } else {
            let next_start = next_utf8_boundary(raw, i);
            out.push_str(&raw[i..next_start]);
            i = next_start;
        }
    }
    ensure!(!in_string, "unterminated string in settings.json");
    Ok(out)
}

fn next_utf8_boundary(raw: &str, idx: usize) -> usize {
    let mut next = idx + 1;
    while next < raw.len() && !raw.is_char_boundary(next) {
        next += 1;
    }
    next
}

fn skip_jsonc_trivia(raw: &str, mut i: usize) -> Result<usize> {
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            ensure!(closed, "unterminated block comment in settings.json");
        } else {
            break;
        }
    }
    Ok(i)
}

fn scan_json_string_end(raw: &str, start: usize) -> Result<usize> {
    let bytes = raw.as_bytes();
    ensure!(bytes.get(start) == Some(&b'"'), "expected JSON string");
    let mut i = start + 1;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escape {
            escape = false;
        } else if b == b'\\' {
            escape = true;
        } else if b == b'"' {
            return Ok(i + 1);
        }
        i += 1;
    }
    bail!("unterminated string in settings.json")
}

fn scan_jsonc_value_end(raw: &str, start: usize) -> Result<usize> {
    let bytes = raw.as_bytes();
    let Some(&first) = bytes.get(start) else {
        bail!("unexpected EOF in settings.json");
    };
    match first {
        b'"' => scan_json_string_end(raw, start),
        b'{' | b'[' => {
            let mut stack = vec![first];
            let mut i = start + 1;
            while i < bytes.len() {
                i = skip_jsonc_trivia(raw, i)?;
                let Some(&b) = bytes.get(i) else {
                    bail!("unterminated container in settings.json");
                };
                match b {
                    b'"' => {
                        i = scan_json_string_end(raw, i)?;
                        continue;
                    }
                    b'{' | b'[' => stack.push(b),
                    b'}' => {
                        ensure!(
                            stack.pop() == Some(b'{'),
                            "mismatched brace in settings.json"
                        );
                        if stack.is_empty() {
                            return Ok(i + 1);
                        }
                    }
                    b']' => {
                        ensure!(
                            stack.pop() == Some(b'['),
                            "mismatched bracket in settings.json"
                        );
                        if stack.is_empty() {
                            return Ok(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            bail!("unterminated container in settings.json")
        }
        _ => {
            let mut i = start;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']' | b'/') {
                    break;
                }
                i += 1;
            }
            Ok(i)
        }
    }
}

struct JsoncEntry {
    key: String,
    key_start: usize,
    val_start: usize,
    val_end: usize,
    trailing_comma: Option<usize>,
}

struct JsoncObject {
    open_brace: usize,
    close_brace: usize,
    entries: Vec<JsoncEntry>,
}

fn parse_jsonc_object(raw: &str, start: usize) -> Result<JsoncObject> {
    let open_brace = skip_jsonc_trivia(raw, start)?;
    ensure!(
        raw.as_bytes().get(open_brace) == Some(&b'{'),
        "VS Code settings.json must contain a JSON object"
    );
    let mut entries = Vec::new();
    let mut i = skip_jsonc_trivia(raw, open_brace + 1)?;
    loop {
        if raw.as_bytes().get(i) == Some(&b'}') {
            return Ok(JsoncObject {
                open_brace,
                close_brace: i,
                entries,
            });
        }
        let key_start = i;
        let key_end = scan_json_string_end(raw, key_start)?;
        let key: String = serde_json::from_str(&raw[key_start..key_end])?;
        i = skip_jsonc_trivia(raw, key_end)?;
        ensure!(
            raw.as_bytes().get(i) == Some(&b':'),
            "expected ':' in settings.json"
        );
        let val_start = skip_jsonc_trivia(raw, i + 1)?;
        let val_end = scan_jsonc_value_end(raw, val_start)?;
        i = skip_jsonc_trivia(raw, val_end)?;
        let trailing_comma = if raw.as_bytes().get(i) == Some(&b',') {
            let pos = i;
            i = skip_jsonc_trivia(raw, i + 1)?;
            Some(pos)
        } else {
            None
        };
        entries.push(JsoncEntry {
            key,
            key_start,
            val_start,
            val_end,
            trailing_comma,
        });
        if trailing_comma.is_none() {
            ensure!(
                raw.as_bytes().get(i) == Some(&b'}'),
                "expected ',' or '}}' in settings.json"
            );
            return Ok(JsoncObject {
                open_brace,
                close_brace: i,
                entries,
            });
        }
    }
}

fn line_indent(raw: &str, pos: usize) -> String {
    let prefix = &raw[..pos];
    let line_start = prefix.rfind('\n').map_or(0, |idx| idx + 1);
    let indent: String = raw[line_start..pos]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    if indent.is_empty() {
        "  ".to_owned()
    } else {
        indent
    }
}

fn apply_text_edits(raw: &str, mut edits: Vec<(usize, usize, String)>) -> Result<String> {
    edits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut out = raw.to_owned();
    let mut prev_start = raw.len();
    for (start, end, replacement) in edits {
        ensure!(
            start <= end
                && end <= prev_start
                && raw.is_char_boundary(start)
                && raw.is_char_boundary(end),
            "invalid or overlapping JSONC edit range"
        );
        out.replace_range(start..end, &replacement);
        prev_start = start;
    }
    Ok(out)
}

fn ensure_no_duplicate_keys(obj: &JsoncObject, keys: &[&str]) -> Result<()> {
    for key in keys {
        let count = obj.entries.iter().filter(|e| e.key == *key).count();
        ensure!(
            count <= 1,
            "duplicate `{key}` key in settings.json; remove duplicates manually"
        );
    }
    Ok(())
}

fn insert_entries_into_jsonc_object(
    raw: &str,
    obj: &JsoncObject,
    items: &[(String, String)],
    edits: &mut Vec<(usize, usize, String)>,
) {
    if items.is_empty() {
        return;
    }
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let parent_indent = {
        let prefix = &raw[..obj.open_brace];
        let ls = prefix.rfind('\n').map_or(0, |idx| idx + 1);
        raw[ls..obj.open_brace]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect::<String>()
    };
    let indent = obj.entries.first().map_or_else(
        || format!("{parent_indent}  "),
        |e| line_indent(raw, e.key_start),
    );
    let before_close = &raw[..obj.close_brace];
    let trimmed_before_close = before_close.trim_end_matches([' ', '\t']);
    let needs_leading_eol = !trimmed_before_close.ends_with('\n');
    let insert_at = if before_close.ends_with('\n') {
        obj.close_brace
    } else {
        trimmed_before_close.len()
    };
    let mut snippet = String::new();
    if let Some(last) = obj.entries.last()
        && last.trailing_comma.is_none()
    {
        if last.val_end == insert_at {
            snippet.push(',');
        } else {
            edits.push((last.val_end, last.val_end, ",".to_owned()));
        }
    }
    if needs_leading_eol {
        snippet.push_str(eol);
    }
    for (idx, (k, v)) in items.iter().enumerate() {
        let sep = if idx + 1 < items.len() { "," } else { "" };
        snippet.push_str(&indent);
        if let Ok(key_json) = serde_json::to_string(k) {
            snippet.push_str(&key_json);
        }
        snippet.push_str(": ");
        snippet.push_str(v);
        snippet.push_str(sep);
        snippet.push_str(eol);
    }
    if needs_leading_eol || insert_at < obj.close_brace || before_close.ends_with('\n') {
        snippet.push_str(&parent_indent);
    }
    edits.push((insert_at, obj.close_brace, snippet));
}

fn schedule_remove_entries(
    obj: &JsoncObject,
    remove_indices: &std::collections::HashSet<usize>,
    edits: &mut Vec<(usize, usize, String)>,
) {
    if remove_indices.is_empty() {
        return;
    }
    let last_kept = (0..obj.entries.len())
        .rev()
        .find(|i| !remove_indices.contains(i));
    for (idx, entry) in obj.entries.iter().enumerate() {
        if remove_indices.contains(&idx) {
            edits.push((entry.key_start, entry.val_end, String::new()));
            if let Some(comma) = entry.trailing_comma {
                edits.push((comma, comma + 1, String::new()));
            }
        } else if Some(idx) == last_kept
            && let Some(comma) = entry.trailing_comma
        {
            edits.push((comma, comma + 1, String::new()));
        }
    }
}

pub(crate) fn merge_ide_settings_jsonc(raw: &str, exe: &Path) -> Result<String> {
    let stripped = strip_jsonc(raw)?;
    let parsed: Value = serde_json::from_str(&stripped)
        .context("settings.json is not valid JSON/JSONC; add snippet manually")?;
    ensure!(
        parsed.is_object(),
        "VS Code settings.json must contain a JSON object"
    );
    let obj = parse_jsonc_object(raw, 0)?;
    ensure_no_duplicate_keys(
        &obj,
        &[
            "rust-analyzer.check.overrideCommand",
            "rust-analyzer.cargo.buildScripts.overrideCommand",
            "rust-analyzer.cargo.extraEnv",
        ],
    )?;
    let override_cmd = ide_override_command(exe);
    let override_str = serde_json::to_string(&override_cmd)?;
    let mut edits = Vec::new();
    let mut inserts = Vec::new();
    for key in [
        "rust-analyzer.check.overrideCommand",
        "rust-analyzer.cargo.buildScripts.overrideCommand",
    ] {
        if let Some(entry) = obj.entries.iter().find(|e| e.key == key) {
            ensure!(
                parsed.get(key).is_some_and(is_dyrust_override),
                "refusing to overwrite existing non-dyrust `{key}` in settings.json"
            );
            edits.push((entry.val_start, entry.val_end, override_str.clone()));
        } else {
            inserts.push((key.to_owned(), override_str.clone()));
        }
    }
    if let Some(extra_entry) = obj
        .entries
        .iter()
        .find(|e| e.key == "rust-analyzer.cargo.extraEnv")
    {
        ensure!(
            parsed["rust-analyzer.cargo.extraEnv"].is_object(),
            "rust-analyzer.cargo.extraEnv must be a JSON object"
        );
        let extra_obj = parse_jsonc_object(raw, extra_entry.val_start)?;
        ensure_no_duplicate_keys(&extra_obj, &["DYRUST_STORAGE_SLOT"])?;
        if let Some(slot_entry) = extra_obj
            .entries
            .iter()
            .find(|e| e.key == "DYRUST_STORAGE_SLOT")
        {
            let existing_slot = parsed["rust-analyzer.cargo.extraEnv"]
                .get("DYRUST_STORAGE_SLOT")
                .and_then(Value::as_str);
            ensure!(
                existing_slot == Some("rust-analyzer"),
                "refusing to overwrite existing custom `DYRUST_STORAGE_SLOT` in settings.json"
            );
            edits.push((
                slot_entry.val_start,
                slot_entry.val_end,
                "\"rust-analyzer\"".to_owned(),
            ));
        } else {
            insert_entries_into_jsonc_object(
                raw,
                &extra_obj,
                &[(
                    "DYRUST_STORAGE_SLOT".to_owned(),
                    "\"rust-analyzer\"".to_owned(),
                )],
                &mut edits,
            );
        }
    } else {
        inserts.push((
            "rust-analyzer.cargo.extraEnv".to_owned(),
            "{ \"DYRUST_STORAGE_SLOT\": \"rust-analyzer\" }".to_owned(),
        ));
    }
    insert_entries_into_jsonc_object(raw, &obj, &inserts, &mut edits);
    let updated = apply_text_edits(raw, edits)?;
    let verify: Value = serde_json::from_str(&strip_jsonc(&updated)?)
        .context("failed to verify updated settings.json")?;
    ensure!(
        verify["rust-analyzer.check.overrideCommand"] == override_cmd
            && verify["rust-analyzer.cargo.buildScripts.overrideCommand"] == override_cmd
            && verify["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"] == "rust-analyzer",
        "failed to verify updated settings.json"
    );
    Ok(updated)
}

pub(crate) fn remove_ide_settings_jsonc(raw: &str) -> Result<Option<String>> {
    let stripped = strip_jsonc(raw)?;
    let parsed: Value = serde_json::from_str(&stripped)
        .context("settings.json is not valid JSON/JSONC; remove snippet manually")?;
    ensure!(
        parsed.is_object(),
        "VS Code settings.json must contain a JSON object"
    );
    let obj = parse_jsonc_object(raw, 0)?;
    ensure_no_duplicate_keys(
        &obj,
        &[
            "rust-analyzer.check.overrideCommand",
            "rust-analyzer.cargo.buildScripts.overrideCommand",
            "rust-analyzer.cargo.extraEnv",
        ],
    )?;
    let mut edits = Vec::new();
    let mut remove_indices = std::collections::HashSet::new();
    let mut removed_keys = Vec::new();
    let mut removed_extra_env_whole = false;
    let mut removed_slot = false;
    let mut changed = false;
    for key in [
        "rust-analyzer.check.overrideCommand",
        "rust-analyzer.cargo.buildScripts.overrideCommand",
    ] {
        if parsed.get(key).is_some_and(is_dyrust_override)
            && let Some(idx) = obj.entries.iter().position(|e| e.key == key)
        {
            remove_indices.insert(idx);
            removed_keys.push(key);
            changed = true;
        }
    }
    if let Some(extra_entry) = obj
        .entries
        .iter()
        .find(|e| e.key == "rust-analyzer.cargo.extraEnv")
        && parsed
            .get("rust-analyzer.cargo.extraEnv")
            .is_some_and(Value::is_object)
    {
        let extra_obj = parse_jsonc_object(raw, extra_entry.val_start)?;
        ensure_no_duplicate_keys(&extra_obj, &["DYRUST_STORAGE_SLOT"])?;
        if let Some(extra_val) = parsed
            .get("rust-analyzer.cargo.extraEnv")
            .and_then(Value::as_object)
            && extra_val.get("DYRUST_STORAGE_SLOT").and_then(Value::as_str) == Some("rust-analyzer")
        {
            let extra_slice = &raw[extra_entry.val_start..extra_entry.val_end];
            let has_comments = extra_slice.contains("//") || extra_slice.contains("/*");
            if extra_obj.entries.len() == 1 && extra_val.len() == 1 && !has_comments {
                if let Some(extra_idx) = obj
                    .entries
                    .iter()
                    .position(|e| e.key == "rust-analyzer.cargo.extraEnv")
                {
                    remove_indices.insert(extra_idx);
                    removed_extra_env_whole = true;
                    changed = true;
                }
            } else if let Some(slot_idx) = extra_obj
                .entries
                .iter()
                .position(|e| e.key == "DYRUST_STORAGE_SLOT")
            {
                let inner_remove = std::collections::HashSet::from([slot_idx]);
                schedule_remove_entries(&extra_obj, &inner_remove, &mut edits);
                removed_slot = true;
                changed = true;
            }
        }
    }
    if !changed {
        return Ok(None);
    }
    schedule_remove_entries(&obj, &remove_indices, &mut edits);
    let updated = apply_text_edits(raw, edits)?;
    let verify: Value = serde_json::from_str(&strip_jsonc(&updated)?)
        .context("failed to verify updated settings.json")?;
    for key in removed_keys {
        ensure!(
            verify.get(key).is_none(),
            "failed to verify removal of `{key}` in settings.json"
        );
    }
    if removed_extra_env_whole {
        ensure!(
            verify.get("rust-analyzer.cargo.extraEnv").is_none(),
            "failed to verify removal of rust-analyzer.cargo.extraEnv"
        );
    } else if removed_slot {
        ensure!(
            verify["rust-analyzer.cargo.extraEnv"]
                .get("DYRUST_STORAGE_SLOT")
                .is_none(),
            "failed to verify removal of DYRUST_STORAGE_SLOT"
        );
    }
    Ok(Some(updated))
}

fn merge_ide_settings(existing: Option<&str>, exe: &Path) -> Result<String> {
    if let Some(raw) = existing
        && !raw.trim().is_empty()
    {
        return merge_ide_settings_jsonc(raw, exe);
    }
    merge_ide_settings_jsonc("{}\n", exe)
}

fn remove_ide_settings(existing: &str) -> Result<Option<String>> {
    remove_ide_settings_jsonc(existing)
}

fn print_storage_hint() {
    let Ok(base) = crate::store::storage_base() else {
        return;
    };
    let root = base.join("managed-v1");
    let free = crate::store::free_space_for(&root);
    let env_storage_set = std::env::var_os("DYRUST_STORAGE_DIR").is_some_and(|v| !v.is_empty());
    let home = crate::cargo_home::cargo_home_dir();
    let cargo_target_dir = crate::fs_util::env_cargo_target_dir();
    for hint in crate::display::storage_hints(
        &root,
        free,
        None,
        env_storage_set,
        home.as_deref(),
        cargo_target_dir.as_deref(),
        None,
    ) {
        println!("{hint}");
    }
}

fn detect_shell_from_env(
    shell_env: Option<&str>,
    nu_ver: bool,
    fish_ver: bool,
    zsh_ver: bool,
    is_windows: bool,
    is_macos: bool,
) -> &'static str {
    if nu_ver {
        return "nushell";
    }
    if fish_ver {
        return "fish";
    }
    if zsh_ver {
        return "zsh";
    }
    if let Some(shell) = shell_env {
        let name = shell
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let stem = name.strip_suffix(".exe").unwrap_or(&name);
        match stem {
            "pwsh" | "powershell" => return "powershell",
            "zsh" => return "zsh",
            "fish" => return "fish",
            "nu" | "nushell" => return "nushell",
            "bash" => return "bash",
            _ => {}
        }
    }
    if is_windows {
        "powershell"
    } else if is_macos {
        "zsh"
    } else {
        "bash"
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct SetupState {
    pub shell_target: &'static str,
    pub shell_profile: Option<PathBuf>,
    pub shell_hook_installed: bool,
    pub shell_hook_outdated: bool,
    pub schedule_installed: bool,
}

fn schedule_is_installed() -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("schtasks")
            .args(["/Query", "/TN", SCHEDULE_TASK_NAME])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(target_os = "macos")]
    {
        let Some(home) = std::env::home_dir() else {
            return false;
        };
        let plist = home.join("Library/LaunchAgents/dev.noxellab.dyrust.maintenance.plist");
        read_existing_text(&plist)
            .ok()
            .flatten()
            .is_some_and(|(s, _)| s.contains("dev.noxellab.dyrust.maintenance"))
    }
    #[cfg(target_os = "linux")]
    {
        let dir = if let Some(xdg) =
            std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute())
        {
            PathBuf::from(xdg).join("systemd/user")
        } else {
            let Some(home) = std::env::home_dir() else {
                return false;
            };
            home.join(".config/systemd/user")
        };
        let timer = dir.join("dyrust-maintenance.timer");
        read_existing_text(&timer)
            .ok()
            .flatten()
            .is_some_and(|(s, _)| s.contains("DyRust"))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

pub(crate) fn inspect_setup_state() -> SetupState {
    let shell_target = detect_shell_target();
    let (shell_profile, shell_hook_installed, shell_hook_outdated) = {
        #[cfg(windows)]
        if shell_target == "powershell"
            && let Some(home) = std::env::home_dir()
        {
            let candidates = powershell_profile_candidates_in(&powershell_profile_roots(&home));
            if let Some((matched, text)) = find_installed_profile(&candidates) {
                let outdated = is_shell_hook_outdated(&text, shell_target);
                (Some(matched), true, outdated)
            } else {
                (default_shell_path(shell_target).ok(), false, false)
            }
        } else {
            let profile = default_shell_path(shell_target).ok();
            match profile
                .as_ref()
                .and_then(|p| find_installed_profile(std::slice::from_ref(p)))
            {
                Some((_, text)) => {
                    let outdated = is_shell_hook_outdated(&text, shell_target);
                    (profile, true, outdated)
                }
                None => (profile, false, false),
            }
        }
        #[cfg(not(windows))]
        {
            let profile = default_shell_path(shell_target).ok();
            match profile
                .as_ref()
                .and_then(|p| find_installed_profile(std::slice::from_ref(p)))
            {
                Some((_, text)) => {
                    let outdated = is_shell_hook_outdated(&text, shell_target);
                    (profile, true, outdated)
                }
                None => (profile, false, false),
            }
        }
    };
    SetupState {
        shell_target,
        shell_profile,
        shell_hook_installed,
        shell_hook_outdated,
        schedule_installed: schedule_is_installed(),
    }
}

pub(crate) fn detect_shell_target() -> &'static str {
    let shell_env = std::env::var("SHELL").ok();
    let nu_ver = std::env::var_os("NU_VERSION").is_some_and(|v| !v.is_empty());
    let fish_ver = std::env::var_os("FISH_VERSION").is_some_and(|v| !v.is_empty());
    let zsh_ver = std::env::var_os("ZSH_VERSION").is_some_and(|v| !v.is_empty());
    detect_shell_from_env(
        shell_env.as_deref(),
        nu_ver,
        fish_ver,
        zsh_ver,
        cfg!(windows),
        cfg!(target_os = "macos"),
    )
}

pub(crate) fn run(
    target: &str,
    install: bool,
    uninstall: bool,
    path: Option<PathBuf>,
) -> Result<i32> {
    if target == "schedule" {
        return run_schedule(install, uninstall, path);
    }
    if !install && !uninstall {
        if target == "ide" {
            let exe = std::env::current_exe()?;
            ensure_regular(&exe)?;
            println!("{}", serde_json::to_string_pretty(&ide_snippet(&exe))?);
        } else if target == "powershell" {
            println!("{}", include_str!("shell.ps1"));
        } else if target == "fish" {
            println!("{FISH_HOOK}");
        } else if target == "nushell" {
            println!("{NUSHELL_HOOK}");
        } else {
            println!("{BASH_HOOK}");
        }
        return Ok(0);
    }

    if target == "ide" {
        let dest = match path {
            Some(p) => p,
            None => default_ide_path()?,
        };
        if install {
            let exe = std::env::current_exe()?;
            ensure_regular(&exe)?;
            let existing = read_existing_text(&dest)?.map(|(s, _)| s);
            let updated = merge_ide_settings(existing.as_deref(), &exe)?;
            ensure_parent(&dest)?;
            write_text_atomic(&dest, &updated)?;
            println!("Updated {}", dest.display());
            print_storage_hint();
        } else {
            let Some((existing, _)) = read_existing_text(&dest)? else {
                println!("Not installed in {}", dest.display());
                return Ok(0);
            };
            match remove_ide_settings(&existing)? {
                Some(updated) => {
                    write_text_atomic(&dest, &updated)?;
                    println!("Removed dyrust settings from {}", dest.display());
                }
                None => println!("Not installed in {}", dest.display()),
            }
        }
        return Ok(0);
    }

    let dest = match path {
        Some(p) => p,
        None => default_shell_path(target)?,
    };
    let snippet = expected_shell_snippet(target);
    if install {
        let (existing, enc) =
            read_existing_text(&dest)?.unwrap_or_else(|| (String::new(), TextEncoding::Utf8));
        let updated = install_shell_text(&existing, snippet)?;
        ensure_parent(&dest)?;
        write_encoded_text_atomic(&dest, &updated, enc)?;
        println!("Installed dyrust hook in {}", dest.display());
        print_storage_hint();
    } else {
        let Some((existing, enc)) = read_existing_text(&dest)? else {
            println!("Not installed in {}", dest.display());
            return Ok(0);
        };
        match uninstall_shell_text(&existing)? {
            Some(updated) => {
                write_encoded_text_atomic(&dest, &updated, enc)?;
                println!("Removed dyrust hook from {}", dest.display());
            }
            None => println!("Not installed in {}", dest.display()),
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_install_is_idempotent_and_cleanly_uninstalls() -> Result<()> {
        let initial = "export FOO=bar\n";
        let once = install_shell_text(initial, BASH_HOOK)?;
        assert!(once.starts_with("export FOO=bar\n\n"));
        assert!(once.contains(START_MARKER));
        assert!(once.contains(END_MARKER));

        let twice = install_shell_text(&once, BASH_HOOK)?;
        assert_eq!(twice, once);

        let removed = uninstall_shell_text(&twice)?.unwrap();
        assert_eq!(removed, initial);
        assert!(uninstall_shell_text(&removed)?.is_none());
        Ok(())
    }

    #[test]
    fn shell_install_handles_crlf_cleanly() -> Result<()> {
        let initial = "Set-StrictMode -Version Latest\r\n";
        let once = install_shell_text(initial, BASH_HOOK)?;
        let twice = install_shell_text(&once, BASH_HOOK)?;
        assert_eq!(twice, once);
        let removed = uninstall_shell_text(&twice)?.unwrap();
        assert_eq!(removed, "Set-StrictMode -Version Latest\r\n");
        Ok(())
    }

    #[test]
    fn corrupted_shell_markers_fail_safely() {
        assert!(install_shell_text(START_MARKER, BASH_HOOK).is_err());
        assert!(uninstall_shell_text(END_MARKER).is_err());
        assert!(install_shell_text(&format!("# {START_MARKER}\n"), BASH_HOOK).is_ok());
    }

    #[test]
    fn ide_uninstall_preserves_custom_override_command() -> Result<()> {
        let existing = r#"{
  "rust-analyzer.check.overrideCommand": ["cargo", "clippy"],
  "rust-analyzer.cargo.extraEnv": { "DYRUST_STORAGE_SLOT": "custom-slot" }
}"#;
        assert!(remove_ide_settings(existing)?.is_none());
        let existing_default = r#"{
  "rust-analyzer.check.overrideCommand": ["cargo", "clippy"],
  "rust-analyzer.cargo.extraEnv": { "DYRUST_STORAGE_SLOT": "rust-analyzer" }
}"#;
        let removed = remove_ide_settings(existing_default)?.unwrap();
        let after: Value = serde_json::from_str(&removed)?;
        assert_eq!(
            after["rust-analyzer.check.overrideCommand"],
            json!(["cargo", "clippy"])
        );
        assert!(after.get("rust-analyzer.cargo.extraEnv").is_none());
        Ok(())
    }

    #[test]
    fn ide_merge_preserves_other_settings_and_extra_env() -> Result<()> {
        let existing = r#"{
  "editor.fontSize": 14,
  "rust-analyzer.cargo.extraEnv": { "CUSTOM": "1" }
}"#;
        let exe = Path::new("/usr/local/bin/dyrust");
        let merged = merge_ide_settings(Some(existing), exe)?;
        let val: Value = serde_json::from_str(&merged)?;
        assert_eq!(val["editor.fontSize"], 14);
        assert_eq!(val["rust-analyzer.cargo.extraEnv"]["CUSTOM"], "1");
        assert_eq!(
            val["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
            "rust-analyzer"
        );
        assert_eq!(
            val["rust-analyzer.check.overrideCommand"][0],
            "/usr/local/bin/dyrust"
        );

        let removed = remove_ide_settings(&merged)?.unwrap();
        let after: Value = serde_json::from_str(&removed)?;
        assert_eq!(after["editor.fontSize"], 14);
        assert_eq!(after["rust-analyzer.cargo.extraEnv"]["CUSTOM"], "1");
        assert!(
            after["rust-analyzer.cargo.extraEnv"]
                .get("DYRUST_STORAGE_SLOT")
                .is_none()
        );
        assert!(after.get("rust-analyzer.check.overrideCommand").is_none());

        let jsonc = "{\n  // keep this comment\n  \"editor.fontSize\": 16, /* block */\n  \"trailing\": true,\n}\n";
        let merged_jsonc = merge_ide_settings(Some(jsonc), exe)?;
        assert!(merged_jsonc.contains("// keep this comment"));
        assert!(merged_jsonc.contains("/* block */"));
        let parsed_jsonc: Value = serde_json::from_str(&strip_jsonc(&merged_jsonc)?)?;
        assert_eq!(parsed_jsonc["editor.fontSize"], 16);
        assert_eq!(
            parsed_jsonc["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
            "rust-analyzer"
        );
        let remerged_jsonc = merge_ide_settings(Some(&merged_jsonc), exe)?;
        assert!(remerged_jsonc.contains("// keep this comment"));
        let removed_jsonc = remove_ide_settings(&remerged_jsonc)?.unwrap();
        assert!(removed_jsonc.contains("// keep this comment"));
        let after_jsonc: Value = serde_json::from_str(&strip_jsonc(&removed_jsonc)?)?;
        assert_eq!(after_jsonc["editor.fontSize"], 16);
        assert_eq!(after_jsonc["trailing"], true);
        assert!(
            after_jsonc
                .get("rust-analyzer.check.overrideCommand")
                .is_none()
        );
        assert!(after_jsonc.get("rust-analyzer.cargo.extraEnv").is_none());

        let jp_jsonc = "{\n  // 日本語コメント\n  \"editor.fontSize\": 12\n}\n";
        let merged_jp = merge_ide_settings(Some(jp_jsonc), exe)?;
        assert!(merged_jp.contains("// 日本語コメント"));
        let removed_jp = remove_ide_settings(&merged_jp)?.unwrap();
        assert!(removed_jp.contains("// 日本語コメント"));
        let after_jp: Value = serde_json::from_str(&strip_jsonc(&removed_jp)?)?;
        assert_eq!(after_jp["editor.fontSize"], 12);
        assert!(
            after_jp
                .get("rust-analyzer.check.overrideCommand")
                .is_none()
        );
        assert!(after_jp.get("rust-analyzer.cargo.extraEnv").is_none());

        let between_comment = "{\n  \"editor.fontSize\": 14 /* keep me */,\n  \"rust-analyzer.check.overrideCommand\": [\"/usr/local/bin/dyrust\", \"check\"] /* keep2 */,\n  \"rust-analyzer.cargo.buildScripts.overrideCommand\": [\"/usr/local/bin/dyrust\", \"check\"],\n  \"rust-analyzer.cargo.extraEnv\": { \"DYRUST_STORAGE_SLOT\": \"rust-analyzer\" }\n}\n";
        let removed_between = remove_ide_settings(between_comment)?.unwrap();
        assert!(removed_between.contains("/* keep me */"));
        assert!(removed_between.contains("/* keep2 */"));
        let after_between: Value = serde_json::from_str(&strip_jsonc(&removed_between)?)?;
        assert_eq!(after_between["editor.fontSize"], 14);
        assert!(
            after_between
                .get("rust-analyzer.check.overrideCommand")
                .is_none()
        );
        assert!(after_between.get("rust-analyzer.cargo.extraEnv").is_none());

        assert!(merge_ide_settings(Some("{ /* unterminated"), exe).is_err());
        assert!(merge_ide_settings(Some("{ \"a\": }"), exe).is_err());

        let compact = "{\"a\":1} // trailing";
        let merged_compact = merge_ide_settings(Some(compact), exe)?;
        assert!(merged_compact.contains("// trailing"));
        let parsed_compact: Value = serde_json::from_str(&strip_jsonc(&merged_compact)?)?;
        assert_eq!(parsed_compact["a"], 1);
        assert_eq!(
            parsed_compact["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
            "rust-analyzer"
        );
        let removed_compact = remove_ide_settings(&merged_compact)?.unwrap();
        let after_compact: Value = serde_json::from_str(&strip_jsonc(&removed_compact)?)?;
        assert_eq!(after_compact["a"], 1);
        assert!(after_compact.get("rust-analyzer.cargo.extraEnv").is_none());

        let compact_extra = "{\"rust-analyzer.cargo.extraEnv\":{\"CUSTOM\":\"1\"}} // comment";
        let merged_ce = merge_ide_settings(Some(compact_extra), exe)?;
        let parsed_ce: Value = serde_json::from_str(&strip_jsonc(&merged_ce)?)?;
        assert_eq!(parsed_ce["rust-analyzer.cargo.extraEnv"]["CUSTOM"], "1");
        assert_eq!(
            parsed_ce["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
            "rust-analyzer"
        );
        let removed_ce = remove_ide_settings(&merged_ce)?.unwrap();
        let after_ce: Value = serde_json::from_str(&strip_jsonc(&removed_ce)?)?;
        assert_eq!(after_ce["rust-analyzer.cargo.extraEnv"]["CUSTOM"], "1");
        assert!(
            after_ce["rust-analyzer.cargo.extraEnv"]
                .get("DYRUST_STORAGE_SLOT")
                .is_none()
        );

        let dup_root = "{\n  // comment\n  \"rust-analyzer.check.overrideCommand\": [\"cargo\", \"clippy\"],\n  \"rust-analyzer.check.overrideCommand\": [\"/usr/local/bin/dyrust\", \"check\"]\n}\n";
        assert!(remove_ide_settings(dup_root).is_err());
        assert!(merge_ide_settings(Some(dup_root), exe).is_err());
        let dup_nested = "{\n  // comment\n  \"rust-analyzer.cargo.extraEnv\": { \"DYRUST_STORAGE_SLOT\": \"custom\", \"DYRUST_STORAGE_SLOT\": \"rust-analyzer\" }\n}\n";
        assert!(remove_ide_settings(dup_nested).is_err());
        assert!(merge_ide_settings(Some(dup_nested), exe).is_err());

        let strict_dup_root = "{\n  \"rust-analyzer.check.overrideCommand\": [\"cargo\", \"clippy\"],\n  \"rust-analyzer.check.overrideCommand\": [\"/usr/local/bin/dyrust\", \"check\"]\n}\n";
        assert!(remove_ide_settings(strict_dup_root).is_err());
        assert!(merge_ide_settings(Some(strict_dup_root), exe).is_err());

        let strict_dup_nested_ra = "{\n  \"rust-analyzer.cargo.extraEnv\": { \"DYRUST_STORAGE_SLOT\": \"custom\", \"DYRUST_STORAGE_SLOT\": \"rust-analyzer\" }\n}\n";
        assert!(remove_ide_settings(strict_dup_nested_ra).is_err());
        assert!(merge_ide_settings(Some(strict_dup_nested_ra), exe).is_err());

        let strict_dup_nested_custom = "{\n  \"rust-analyzer.cargo.extraEnv\": { \"DYRUST_STORAGE_SLOT\": \"rust-analyzer\", \"DYRUST_STORAGE_SLOT\": \"custom\" }\n}\n";
        assert!(remove_ide_settings(strict_dup_nested_custom).is_err());
        assert!(merge_ide_settings(Some(strict_dup_nested_custom), exe).is_err());

        let empty_merged = merge_ide_settings(Some("{}"), exe)?;
        let empty_parsed: Value = serde_json::from_str(&empty_merged)?;
        assert_eq!(
            empty_parsed["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
            "rust-analyzer"
        );
        let empty_removed = remove_ide_settings(&empty_merged)?.unwrap();
        let empty_after: Value = serde_json::from_str(&empty_removed)?;
        assert_eq!(empty_after, json!({}));
        Ok(())
    }

    #[test]
    fn schedule_install_and_uninstall_round_trip_with_custom_path() -> Result<()> {
        let exe = Path::new("/opt/dyrust");
        let xml = windows_task_xml(exe, Some(r"C:\custom\store"))?;
        assert!(xml.contains(SCHEDULE_TASK_NAME));
        assert!(
            xml.contains("prune --apply --if-enabled --storage-dir &quot;C:\\custom\\store&quot;")
        );
        let root_xml = windows_task_xml(exe, Some(r"D:\"))?;
        assert!(root_xml.contains("prune --apply --if-enabled --storage-dir &quot;D:\\\\&quot;"));
        let utf16 = encode_windows_task_xml_utf16le(&root_xml);
        assert!(utf16.starts_with(&[0xFF, 0xFE]));
        let (chunks, rem) = utf16[2..].as_chunks::<2>();
        assert!(rem.is_empty());
        let decoded = String::from_utf16(
            &chunks
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        )?;
        assert!(decoded.contains("encoding=\"UTF-16\""));
        assert!(decoded.contains("prune --apply --if-enabled --storage-dir &quot;D:\\\\&quot;"));
        let svc = systemd_service_unit(
            Path::new(r#"/opt/my "dy\rust"/dyrust%$"#),
            Some("/custom/store%$1"),
        )?;
        assert!(svc.contains(r#"Environment="DYRUST_STORAGE_DIR=/custom/store%%$1""#));
        assert!(
            svc.contains(
                r#"ExecStart="/opt/my \"dy\\rust\"/dyrust%%$$" prune --apply --if-enabled"#
            )
        );
        assert!(systemd_timer_unit().contains("OnCalendar=daily"));
        let plist = macos_launch_agent_plist(exe, Some("/custom/store"))?;
        assert!(plist.contains("dev.noxellab.dyrust.maintenance"));
        assert!(plist.contains("<key>DYRUST_STORAGE_DIR</key>"));
        assert!(plist.contains("<string>/custom/store</string>"));
        assert!(windows_task_xml(exe, Some("C:\\bad\npath")).is_err());
        assert!(systemd_service_unit(exe, Some("/bad\npath")).is_err());
        assert!(systemd_service_unit(Path::new("/bad\r/dyrust"), None).is_err());
        assert!(macos_launch_agent_plist(exe, Some("/bad\x07path")).is_err());

        let utf16_tmp = tempfile::tempdir()?;
        let utf16_path = utf16_tmp.path().join("task.xml");
        write_bytes_atomic(&utf16_path, &utf16)?;
        assert_eq!(
            read_existing_text(&utf16_path)?
                .as_ref()
                .map(|(s, e)| (s.as_str(), *e)),
            Some((decoded.as_str(), TextEncoding::Utf16LeBom))
        );
        for (name, enc, initial) in [
            ("utf16.ps1", TextEncoding::Utf16LeBom, "# 日本語\n"),
            ("utf8bom.sh", TextEncoding::Utf8Bom, "export FOO=1\n"),
        ] {
            let p = utf16_tmp.path().join(name);
            write_encoded_text_atomic(&p, initial, enc)?;
            run(
                if name.ends_with(".ps1") {
                    "powershell"
                } else {
                    "bash"
                },
                true,
                false,
                Some(p.clone()),
            )?;
            run(
                if name.ends_with(".ps1") {
                    "powershell"
                } else {
                    "bash"
                },
                true,
                false,
                Some(p.clone()),
            )?;
            let (after_install, after_enc) = read_existing_text(&p)?.unwrap();
            assert_eq!(after_enc, enc);
            assert_eq!(after_install.matches(START_MARKER).count(), 1);
            run(
                if name.ends_with(".ps1") {
                    "powershell"
                } else {
                    "bash"
                },
                false,
                true,
                Some(p.clone()),
            )?;
            let (after_remove, rem_enc) = read_existing_text(&p)?.unwrap();
            assert_eq!(rem_enc, enc);
            assert_eq!(after_remove, initial);
        }
        let bom_ide = utf16_tmp.path().join("settings.json");
        write_encoded_text_atomic(
            &bom_ide,
            "{\"editor.fontSize\": 12}\n",
            TextEncoding::Utf8Bom,
        )?;
        run("ide", true, false, Some(bom_ide.clone()))?;
        let raw_ide = fs::read(&bom_ide)?;
        assert!(!raw_ide.starts_with(&[0xEF, 0xBB, 0xBF]));
        let parsed_ide: Value = serde_json::from_slice(&raw_ide)?;
        assert_eq!(parsed_ide["editor.fontSize"], 12);

        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            let temp = tempfile::tempdir()?;
            let custom = temp.path().join(if cfg!(target_os = "linux") {
                "systemd-user"
            } else {
                "dyrust-task.xml"
            });
            let unrelated = if cfg!(target_os = "linux") {
                fs::create_dir_all(&custom)?;
                custom.join("dyrust-maintenance.service")
            } else {
                custom.clone()
            };
            fs::write(&unrelated, "unrelated content")?;
            assert!(run("schedule", false, true, Some(custom.clone())).is_err());
            assert_eq!(fs::read_to_string(&unrelated)?, "unrelated content");
            fs::remove_file(&unrelated)?;

            run("schedule", true, false, Some(custom.clone()))?;
            assert!(custom.exists());
            run("schedule", false, true, Some(custom.clone()))?;
            if cfg!(target_os = "linux") {
                assert!(!custom.join("dyrust-maintenance.timer").exists());
            } else {
                assert!(!custom.exists());
            }
        }
        Ok(())
    }

    #[test]
    fn shell_hooks_list_all_managed_cargo_subcommands() -> Result<()> {
        for sub in crate::auto::CARGO_SUBCOMMANDS {
            assert!(
                BASH_HOOK.contains(sub),
                "BASH_HOOK missing managed subcommand `{sub}`"
            );
            assert!(
                FISH_HOOK.contains(sub),
                "FISH_HOOK missing managed subcommand `{sub}`"
            );
        }
        let temp = tempfile::tempdir()?;
        for (target, snippet) in [("fish", FISH_HOOK), ("nushell", NUSHELL_HOOK)] {
            let dest = temp.path().join(format!("config.{target}"));
            run(target, true, false, Some(dest.clone()))?;
            let content = fs::read_to_string(&dest)?;
            assert!(content.contains(snippet));
            run(target, true, false, Some(dest.clone()))?;
            assert_eq!(fs::read_to_string(&dest)?, content);
            run(target, false, true, Some(dest.clone()))?;
            assert!(!fs::read_to_string(&dest)?.contains(snippet));
        }
        Ok(())
    }

    #[test]
    fn detect_shell_from_env_covers_all_branches() {
        assert_eq!(
            detect_shell_from_env(Some("/bin/bash"), true, true, true, true, false),
            "nushell"
        );
        assert_eq!(
            detect_shell_from_env(Some("/bin/bash"), false, true, true, true, false),
            "fish"
        );
        assert_eq!(
            detect_shell_from_env(Some("/bin/bash"), false, false, true, true, false),
            "zsh"
        );
        assert_eq!(
            detect_shell_from_env(
                Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
                false,
                false,
                false,
                false,
                false
            ),
            "powershell"
        );
        assert_eq!(
            detect_shell_from_env(Some("powershell.EXE"), false, false, false, false, false),
            "powershell"
        );
        assert_eq!(
            detect_shell_from_env(Some("/bin/zsh"), false, false, false, true, false),
            "zsh"
        );
        assert_eq!(
            detect_shell_from_env(Some("/usr/bin/fish"), false, false, false, true, false),
            "fish"
        );
        assert_eq!(
            detect_shell_from_env(
                Some("/opt/homebrew/bin/nu"),
                false,
                false,
                false,
                true,
                false
            ),
            "nushell"
        );
        assert_eq!(
            detect_shell_from_env(Some("/usr/bin/nushell"), false, false, false, true, false),
            "nushell"
        );
        assert_eq!(
            detect_shell_from_env(Some("/bin/bash"), false, false, false, true, false),
            "bash"
        );
        assert_eq!(
            detect_shell_from_env(Some("/bin/sh"), false, false, false, true, false),
            "powershell"
        );
        assert_eq!(
            detect_shell_from_env(None, false, false, false, false, true),
            "zsh"
        );
        assert_eq!(
            detect_shell_from_env(None, false, false, false, false, false),
            "bash"
        );
    }

    #[test]
    fn find_installed_profile_detects_secondary_powershell_candidate() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let candidates = powershell_profile_candidates_in(&[temp.path().to_owned()]);
        assert_eq!(candidates.len(), 2);
        fs::create_dir_all(candidates[0].parent().unwrap())?;
        fs::create_dir_all(candidates[1].parent().unwrap())?;
        fs::write(&candidates[0], "# empty pwsh7 profile\n")?;
        assert_eq!(find_installed_profile(&candidates), None);
        fs::write(
            &candidates[1],
            format!("{START_MARKER}\n# hook\n{END_MARKER}\n"),
        )?;
        assert_eq!(
            find_installed_profile(&candidates)
                .map(|(p, _)| p)
                .as_deref(),
            Some(candidates[1].as_path())
        );
        assert_eq!(
            select_powershell_profile_in(&[temp.path().to_owned()]).as_deref(),
            Some(candidates[1].as_path())
        );
        let fresh = install_shell_text("", BASH_HOOK)?;
        assert!(!is_shell_hook_outdated(&fresh, "bash"));
        assert!(!is_shell_hook_outdated(
            &fresh.replace('\n', "\r\n"),
            "bash"
        ));
        let stale = format!("{START_MARKER}\ncargo() {{ command cargo \"$@\"; }}\n{END_MARKER}\n");
        assert!(is_shell_hook_outdated(&stale, "bash"));
        Ok(())
    }

    #[test]
    fn ide_merge_refuses_conflicting_non_dyrust_settings() {
        let exe = Path::new("/usr/local/bin/dyrust");
        let custom_cmd = r#"{ "rust-analyzer.check.overrideCommand": ["cargo", "clippy"] }"#;
        assert!(merge_ide_settings_jsonc(custom_cmd, exe).is_err());

        let custom_bs =
            r#"{ "rust-analyzer.cargo.buildScripts.overrideCommand": ["cargo", "check"] }"#;
        assert!(merge_ide_settings_jsonc(custom_bs, exe).is_err());

        let custom_slot =
            r#"{ "rust-analyzer.cargo.extraEnv": { "DYRUST_STORAGE_SLOT": "custom" } }"#;
        assert!(merge_ide_settings_jsonc(custom_slot, exe).is_err());

        let idempotent = merge_ide_settings_jsonc("{}", exe).unwrap();
        assert!(merge_ide_settings_jsonc(&idempotent, exe).is_ok());
    }
}
