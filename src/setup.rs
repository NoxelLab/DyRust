use crate::fs_util::{
    ensure_dir, ensure_regular, is_plain_path, write_bytes_atomic, write_text_atomic,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};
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

fn run_schedule(install: bool, uninstall: bool, path: Option<PathBuf>) -> Result<i32> {
    let exe = std::env::current_exe()?;
    ensure_regular(&exe)?;
    let storage_dir = configured_storage_dir()?;
    if !install && !uninstall {
        #[cfg(windows)]
        {
            print!("{}", windows_task_xml(&exe, storage_dir.as_deref())?);
        }
        #[cfg(target_os = "macos")]
        {
            print!(
                "{}",
                macos_launch_agent_plist(&exe, storage_dir.as_deref())?
            );
        }
        #[cfg(target_os = "linux")]
        {
            println!(
                "# dyrust-maintenance.service\n{}\n# dyrust-maintenance.timer\n{}",
                systemd_service_unit(&exe, storage_dir.as_deref())?,
                systemd_timer_unit()
            );
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        bail!("scheduled maintenance is only supported on Windows, Linux, and macOS");
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        return Ok(0);
    }

    #[cfg(windows)]
    {
        if let Some(dest) = path {
            if install {
                ensure_parent(&dest)?;
                let xml = windows_task_xml(&exe, storage_dir.as_deref())?;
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
            let xml = windows_task_xml(&exe, storage_dir.as_deref())?;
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
    {
        let custom = path.is_some();
        let dest = match path {
            Some(p) => p,
            None => std::env::home_dir()
                .context("missing home directory")?
                .join("Library/LaunchAgents/dev.noxellab.dyrust.maintenance.plist"),
        };
        if install {
            ensure_parent(&dest)?;
            write_text_atomic(
                &dest,
                &macos_launch_agent_plist(&exe, storage_dir.as_deref())?,
            )?;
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
                let _ = std::process::Command::new("launchctl")
                    .args(["unload", "-w"])
                    .arg(&dest)
                    .status();
            }
            fs::remove_file(&dest)?;
            println!("Removed LaunchAgent from {}", dest.display());
        }
        Ok(0)
    }

    #[cfg(target_os = "linux")]
    {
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
            write_text_atomic(
                &service,
                &systemd_service_unit(&exe, storage_dir.as_deref())?,
            )?;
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
                let _ = std::process::Command::new("systemctl")
                    .args(["--user", "disable", "--now", "dyrust-maintenance.timer"])
                    .status();
            }
            let removed = !owned.is_empty();
            for f in owned {
                fs::remove_file(f)?;
            }
            if removed && !custom {
                let _ = std::process::Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status();
            }
            if removed {
                println!("Removed systemd user timer from {}", dir.display());
            } else {
                println!("Not installed in {}", dir.display());
            }
        }
        Ok(0)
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
        out.push(docs.join("PowerShell/Microsoft.PowerShell_profile.ps1"));
        out.push(docs.join("WindowsPowerShell/Microsoft.PowerShell_profile.ps1"));
    }
    out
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

fn find_installed_profile(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates.iter().find_map(|path| {
        read_existing_text(path)
            .ok()
            .flatten()
            .is_some_and(|(text, _)| text.contains(START_MARKER) && text.contains(END_MARKER))
            .then(|| path.clone())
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
                Ok(PathBuf::from(appdata).join("nushell/config.nu"))
            }
            #[cfg(target_os = "macos")]
            {
                Ok(home.join("Library/Application Support/nushell/config.nu"))
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                if let Some(xdg) =
                    std::env::var_os("XDG_CONFIG_HOME").filter(|v| Path::new(v).is_absolute())
                {
                    Ok(PathBuf::from(xdg).join("nushell/config.nu"))
                } else {
                    Ok(home.join(".config/nushell/config.nu"))
                }
            }
        }
        "powershell" => {
            #[cfg(windows)]
            {
                let roots = powershell_profile_roots(&home);
                let candidates = powershell_profile_candidates_in(&roots);
                if let Some(existing) = candidates.into_iter().find(|p| p.exists()) {
                    Ok(existing)
                } else if !roots[0].join("PowerShell").exists()
                    && !roots[0].join("WindowsPowerShell").exists()
                    && let Some(od_dir) = roots.iter().skip(1).find_map(|docs| {
                        ["PowerShell", "WindowsPowerShell"]
                            .into_iter()
                            .find(|sub| docs.join(sub).exists())
                            .map(|sub| docs.join(sub).join("Microsoft.PowerShell_profile.ps1"))
                    })
                {
                    Ok(od_dir)
                } else if !roots[0].exists()
                    && let Some(od) = roots.iter().skip(1).find(|p| p.exists())
                {
                    Ok(od.join("PowerShell/Microsoft.PowerShell_profile.ps1"))
                } else {
                    Ok(roots[0].join("PowerShell/Microsoft.PowerShell_profile.ps1"))
                }
            }
            #[cfg(not(windows))]
            {
                Ok(home.join(".config/powershell/Microsoft.PowerShell_profile.ps1"))
            }
        }
        _ => bail!("unsupported shell target: {target}"),
    }
}

fn default_ide_path() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let appdata = std::env::var_os("APPDATA").context("missing APPDATA")?;
        Ok(PathBuf::from(appdata).join("Code/User/settings.json"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::home_dir().context("missing home directory")?;
        Ok(home.join("Library/Application Support/Code/User/settings.json"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let home = std::env::home_dir().context("missing home directory")?;
        Ok(home.join(".config/Code/User/settings.json"))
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

fn merge_ide_settings(existing: Option<&str>, exe: &Path) -> Result<String> {
    let mut map: Map<String, Value> = match existing {
        Some(raw) if !raw.trim().is_empty() => match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(obj)) => obj,
            Ok(_) => bail!("VS Code settings.json must contain a JSON object"),
            Err(_) => {
                bail!(
                    "settings.json is not strict JSON (e.g. comments/JSONC); add snippet manually"
                )
            }
        },
        _ => Map::new(),
    };
    let override_cmd = ide_override_command(exe);
    map.insert(
        "rust-analyzer.check.overrideCommand".to_owned(),
        override_cmd.clone(),
    );
    map.insert(
        "rust-analyzer.cargo.buildScripts.overrideCommand".to_owned(),
        override_cmd,
    );
    let extra = map
        .entry("rust-analyzer.cargo.extraEnv".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(extra_obj) = extra.as_object_mut() else {
        bail!("rust-analyzer.cargo.extraEnv must be a JSON object");
    };
    extra_obj.insert("DYRUST_STORAGE_SLOT".to_owned(), json!("rust-analyzer"));
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(map))?
    ))
}

fn remove_ide_settings(existing: &str) -> Result<Option<String>> {
    let mut map: Map<String, Value> = match serde_json::from_str::<Value>(existing) {
        Ok(Value::Object(obj)) => obj,
        Ok(_) => bail!("VS Code settings.json must contain a JSON object"),
        Err(_) => {
            bail!("settings.json is not strict JSON (e.g. comments/JSONC); remove snippet manually")
        }
    };
    let mut changed = false;
    for key in [
        "rust-analyzer.check.overrideCommand",
        "rust-analyzer.cargo.buildScripts.overrideCommand",
    ] {
        if map.get(key).is_some_and(is_dyrust_override) {
            map.remove(key);
            changed = true;
        }
    }
    if let Some(Value::Object(extra)) = map.get_mut("rust-analyzer.cargo.extraEnv") {
        if extra.get("DYRUST_STORAGE_SLOT").and_then(Value::as_str) == Some("rust-analyzer") {
            extra.remove("DYRUST_STORAGE_SLOT");
            changed = true;
        }
        if extra.is_empty() {
            map.remove("rust-analyzer.cargo.extraEnv");
        }
    }
    if !changed {
        return Ok(None);
    }
    Ok(Some(format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(map))?
    )))
}

fn print_storage_hint() {
    let Ok(base) = crate::store::storage_base() else {
        return;
    };
    let root = base.join("managed-v1");
    let free = crate::store::free_space_for(&root);
    let env_storage_set = std::env::var_os("DYRUST_STORAGE_DIR").is_some_and(|v| !v.is_empty());
    let home = crate::cargo_home::cargo_home_dir();
    let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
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
    let (shell_profile, shell_hook_installed) = {
        #[cfg(windows)]
        if shell_target == "powershell"
            && let Some(home) = std::env::home_dir()
        {
            let candidates = powershell_profile_candidates_in(&powershell_profile_roots(&home));
            if let Some(matched) = find_installed_profile(&candidates) {
                (Some(matched), true)
            } else {
                (default_shell_path(shell_target).ok(), false)
            }
        } else {
            let profile = default_shell_path(shell_target).ok();
            let installed = profile
                .as_ref()
                .and_then(|p| find_installed_profile(std::slice::from_ref(p)))
                .is_some();
            (profile, installed)
        }
        #[cfg(not(windows))]
        {
            let profile = default_shell_path(shell_target).ok();
            let installed = profile
                .as_ref()
                .and_then(|p| find_installed_profile(std::slice::from_ref(p)))
                .is_some();
            (profile, installed)
        }
    };
    SetupState {
        shell_target,
        shell_profile,
        shell_hook_installed,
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
    let snippet = match target {
        "powershell" => include_str!("shell.ps1"),
        "fish" => FISH_HOOK,
        "nushell" => NUSHELL_HOOK,
        _ => BASH_HOOK,
    };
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
        assert!(merge_ide_settings(Some("{ // comment\n}"), exe).is_err());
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
            find_installed_profile(&candidates).as_deref(),
            Some(candidates[1].as_path())
        );
        Ok(())
    }
}
