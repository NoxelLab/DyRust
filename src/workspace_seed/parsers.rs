use super::*;

fn is_forbidden_env_key(key: &str) -> bool {
    matches!(
        key,
        "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH" | "OUT_DIR" | "CARGO_TARGET_TMPDIR"
    ) || key.starts_with("CARGO_BIN_EXE_")
}

pub(super) fn src_root_variants(src_root: &Path) -> Vec<String> {
    let raw = src_root.to_string_lossy().into_owned();
    let mut bases = vec![raw.clone()];
    if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        let rest = &raw[8..];
        bases.push(format!(r"\\{rest}"));
        bases.push(format!(r"\\?\UNC\{rest}"));
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        bases.push(rest.to_owned());
    } else if let Some(rest) = raw.strip_prefix(r"\\")
        && !raw.starts_with(r"\\.\")
    {
        bases.push(format!(r"\\?\UNC\{rest}"));
    } else if has_windows_drive_prefix(&raw) {
        bases.push(format!(r"\\?\{raw}"));
    }
    let mut out = Vec::new();
    for base in bases {
        let slash = base.replace('\\', "/");
        let escaped = base.replace('\\', "\\\\");
        for v in [base, slash, escaped] {
            if !v.is_empty() && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

fn contains_src_root(text: &str, variants: &[String]) -> bool {
    if cfg!(windows) {
        let lower = text.to_ascii_lowercase();
        variants
            .iter()
            .any(|v| lower.contains(&v.to_ascii_lowercase()))
    } else {
        variants.iter().any(|v| text.contains(v.as_str()))
    }
}

fn check_env_entry(
    key: &str,
    val: Option<&str>,
    variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> bool {
    if key.is_empty() || key.contains('\0') || is_forbidden_env_key(key) {
        return false;
    }
    if let Some(v) = val
        && (v.contains('\0') || contains_src_root(v, variants))
    {
        return false;
    }
    env_lookup(key).as_deref() == val
}

fn unescape_dep_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(' ') => out.push(' '),
                Some(':') => out.push(':'),
                Some('#') => out.push('#'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn split_dep_tokens(text: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                #[cfg(windows)]
                {
                    match chars.peek() {
                        Some(&' ') => {
                            chars.next();
                            cur.push(' ');
                        }
                        Some(_) => cur.push('\\'),
                        None => return None,
                    }
                }
                #[cfg(not(windows))]
                {
                    match chars.next() {
                        Some(' ') => cur.push(' '),
                        Some(':') => cur.push(':'),
                        Some('#') => cur.push('#'),
                        Some('\\') => cur.push('\\'),
                        Some(other) => {
                            cur.push('\\');
                            cur.push(other);
                        }
                        None => return None,
                    }
                }
            }
            ' ' | '\t' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Some(tokens)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || has_windows_drive_prefix(raw)
    {
        return None;
    }
    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn path_within_member(norm: &str, rel_dir: &str) -> bool {
    if rel_dir == "." {
        true
    } else {
        let prefix = format!("{rel_dir}/");
        if cfg!(windows) {
            norm.to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
        } else {
            norm.starts_with(&prefix)
        }
    }
}

pub(crate) fn parse_rustc_dep_file(
    content: &str,
    rel_dir: &str,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Option<BTreeSet<String>> {
    let mut tracked = BTreeSet::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# env-dep:") {
            match rest.split_once('=') {
                Some((key, val_raw)) => {
                    let val = unescape_dep_token(val_raw)?;
                    if !check_env_entry(key, Some(&val), src_variants, env_lookup) {
                        return None;
                    }
                }
                None => {
                    let key = rest.trim();
                    if !check_env_entry(key, None, src_variants, env_lookup) {
                        return None;
                    }
                }
            }
            continue;
        }
        if line.starts_with('#') {
            return None;
        }
        if let Some((_, rhs)) = line.split_once(": ") {
            let tokens = split_dep_tokens(rhs)?;
            for tok in tokens {
                let norm = normalize_rel_path(&tok)?;
                if !path_within_member(&norm, rel_dir) {
                    return None;
                }
                tracked.insert(norm);
            }
        } else {
            let phony = line.strip_suffix(':')?;
            let tokens = split_dep_tokens(phony)?;
            for tok in tokens {
                let norm = normalize_rel_path(&tok)?;
                if !path_within_member(&norm, rel_dir) {
                    return None;
                }
                tracked.insert(norm);
            }
        }
    }
    if tracked.is_empty() {
        None
    } else {
        Some(tracked)
    }
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let val = *bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    Some(val)
}

fn read_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = usize::try_from(read_u32_le(bytes, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    String::from_utf8(slice.to_vec()).ok()
}

pub(crate) fn verify_cargo_dep_info_bin(
    bytes: &[u8],
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    if bytes[..5] != [1, 0, 0, 0, 0xFF] {
        return false;
    }
    let has_env = bytes[5];
    if has_env > 1 {
        return false;
    }
    let mut pos = 6usize;
    let Some(file_count) = read_u32_le(bytes, &mut pos) else {
        return false;
    };
    if file_count == 0 {
        return false;
    }
    for _ in 0..file_count {
        let Some(path_type) = read_u8(bytes, &mut pos) else {
            return false;
        };
        if path_type != 0 {
            return false;
        }
        let Some(path) = read_str(bytes, &mut pos) else {
            return false;
        };
        if contains_src_root(&path, src_variants) || normalize_rel_path(&path).is_none() {
            return false;
        }
        let Some(checksum_tag) = read_u8(bytes, &mut pos) else {
            return false;
        };
        if checksum_tag != 0 {
            return false;
        }
    }
    if has_env == 1 {
        let Some(env_count) = read_u32_le(bytes, &mut pos) else {
            return false;
        };
        for _ in 0..env_count {
            let Some(key) = read_str(bytes, &mut pos) else {
                return false;
            };
            let Some(val_tag) = read_u8(bytes, &mut pos) else {
                return false;
            };
            let val = match val_tag {
                0 => None,
                1 => {
                    let Some(v) = read_str(bytes, &mut pos) else {
                        return false;
                    };
                    Some(v)
                }
                _ => return false,
            };
            if !check_env_entry(&key, val.as_deref(), src_variants, env_lookup) {
                return false;
            }
        }
    }
    pos == bytes.len()
}

pub(super) fn verify_fingerprint_json(raw: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let Some(local) = val.get("local").and_then(Value::as_array) else {
        return false;
    };
    if local.is_empty() {
        return false;
    }
    local.iter().all(|item| {
        item.as_object()
            .is_some_and(|obj| obj.len() == 1 && obj.contains_key("CheckDepInfo"))
    })
}
