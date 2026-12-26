use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
pub fn decode(raw: &[u8]) -> Option<String> {
    if raw.starts_with(&[0xff, 0xfe, 0, 0]) || raw.starts_with(&[0, 0, 0xfe, 0xff]) {
        return None;
    }
    let s = if raw.starts_with(&[0xff, 0xfe]) || raw.starts_with(&[0xfe, 0xff]) {
        let le = raw[0] == 0xff;
        let body = &raw[2..];
        if body.len() % 2 != 0 {
            return None;
        }
        String::from_utf16(
            &body
                .chunks_exact(2)
                .map(|p| {
                    if le {
                        u16::from_le_bytes([p[0], p[1]])
                    } else {
                        u16::from_be_bytes([p[0], p[1]])
                    }
                })
                .collect::<Vec<_>>(),
        )
        .ok()?
    } else {
        String::from_utf8(
            raw.strip_prefix(&[0xef, 0xbb, 0xbf])
                .unwrap_or(raw)
                .to_vec(),
        )
        .ok()?
    };
    if s.contains('\0') {
        None
    } else {
        Some(s)
    }
}
pub fn clean(s: &str) -> String {
    s.chars().map(|c|if c.is_control()||matches!(c,'\u{00ad}'|'\u{061c}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'){format!("\\u{:04x}",c as u32)}else{c.to_string()}).collect()
}
pub fn offline(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return m.file_attributes() & (0x1000 | 0x40000 | 0x400000) != 0;
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        false
    }
}
pub fn read_bounded(
    path: &Path,
    initial: &fs::Metadata,
    max: u64,
    c: &AtomicBool,
    budget: &mut u64,
) -> Result<Vec<u8>, String> {
    if offline(initial) || initial.len() > max || initial.len() > *budget {
        return Err("File outside read bounds".into());
    }
    let (mut f, m) = crate::fileguard::open_regular(path, max, true)?;
    if offline(&m) || !crate::fileguard::same(initial, &m) {
        return Err("File changed before read".into());
    }
    let mut data = Vec::with_capacity(m.len() as usize);
    let mut buf = [0u8; 65536];
    let mut left = m.len();
    while left > 0 {
        if c.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let cap = left.min(buf.len() as u64) as usize;
        let n = f.read(&mut buf[..cap]).map_err(|_| "Read failure")?;
        if n == 0 {
            return Err("File changed during scan".into());
        }
        left -= n as u64;
        *budget -= n as u64;
        data.extend_from_slice(&buf[..n]);
    }
    if !crate::fileguard::unchanged(path, &f, &m, data.len() as u64) {
        return Err("File changed during scan".into());
    }
    Ok(data)
}
pub fn save<T: serde::Serialize>(data: &T, path: &Path) -> Result<(), String> {
    if crate::fileguard::remote(path) {
        return Err("Remote paths unsupported".into());
    }
    let parent = path
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    crate::fileguard::ordinary_tree(parent)?;
    let bytes = serde_json::to_vec_pretty(data).map_err(|_| "Report encoding failed")?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err("Report exceeds 64 MiB limit".into());
    }
    let mut op = fs::OpenOptions::new();
    op.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.mode(0o600);
    }
    let mut f = op
        .open(path)
        .map_err(|_| "Unable to create new report (existing files refused)")?;
    f.write_all(&bytes)
        .map_err(|_| "Report write failed; new partial output may remain".into())
}

pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    let mut remaining = text;
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let separator = remaining.char_indices().find(|(_, c)| {
            matches!(
                *c,
                '\n' | '\r'
                    | '\u{000b}'
                    | '\u{000c}'
                    | '\u{001c}'
                    | '\u{001d}'
                    | '\u{001e}'
                    | '\u{0085}'
                    | '\u{2028}'
                    | '\u{2029}'
            )
        });
        if let Some((i, c)) = separator {
            let original = remaining;
            let mut end = i + c.len_utf8();
            if c == '\r' && original[end..].starts_with('\n') {
                end += 1
            }
            remaining = &original[end..];
            Some(&original[..i])
        } else {
            let original = remaining;
            remaining = "";
            Some(original)
        }
    })
}
