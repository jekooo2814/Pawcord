//! `SemanticColors::get`/`get_mut` locator and theme extractor.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use iced_x86::{Decoder, DecoderOptions, OpKind};
use retour::RawDetour;

use crate::entry::log;
use crate::scan::Image;

#[derive(Clone)]
pub struct Theme {
    pub name: String,
    pub author: String,
    pub colors: Vec<(String, u32)>,
}

impl Theme {
    pub fn color(&self, token: &str) -> Option<u32> {
        self.colors
            .iter()
            .find(|(name, _)| name == token)
            .map(|(_, color)| *color)
    }
}

/// Read `theme.css`, parse the `:root` variables and report it.
/// Returns `None` only when the file itself cannot be read.
pub fn load_and_report(config_dir: &Path) -> Option<Theme> {
    let path = config_dir.join("theme.css");
    let text = match fs::read_to_string(&path) {
        Err(err) => {
            log(&format!("no theme: {}: {}", path.display(), err));
            return None;
        }
        Ok(text) => text,
    };

    let theme = parse(&text);
    log(&format!(
        "theme \"{}\" by {}: {} colors",
        theme.name,
        theme.author,
        theme.colors.len()
    ));
    Some(theme)
}

struct Metadata {
    name: String,
    author: String,
}

fn parse_metadata(comment: &str, meta: &mut Metadata) {
    for line in comment.lines() {
        let line = line.trim().trim_start_matches('*').trim();
        if let Some(rest) = line.strip_prefix("@name") {
            let value = rest.trim();
            if !value.is_empty() {
                meta.name = value.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("@author") {
            let value = rest.trim();
            if !value.is_empty() {
                meta.author = value.to_string();
            }
        }
    }
}

fn parse_color(value: &str) -> Option<u32> {
    let hex = value.strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let rgba = match hex.len() {
        6 => format!("{hex}ff"),
        8 => hex.to_string(),
        _ => return None,
    };
    u32::from_str_radix(&rgba, 16).ok()
}

fn line_of(text: &str, offset: usize) -> usize {
    text.as_bytes()[..offset.min(text.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn warn(text: &str, offset: usize, snippet: &str, reason: &str) {
    log(&format!(
        "theme: line {}: ignored `{}`: {}",
        line_of(text, offset),
        snippet.trim(),
        reason
    ));
}

pub fn parse(text: &str) -> Theme {
    let mut meta = Metadata {
        name: "theme".to_string(),
        author: "Unknown Author".to_string(),
    };
    let mut colors: Vec<(String, u32)> = Vec::new();

    // Split out comments first, reading metadata from them, and blank their
    // bytes while preserving offsets/line numbers for diagnostics.
    let mut cleaned = text.as_bytes().to_vec();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let start = i;
            let Some(rel) = text[i + 2..].find("*/") else {
                break;
            };
            let end = i + 2 + rel + 2;
            parse_metadata(&text[i + 2..end - 2], &mut meta);
            for b in &mut cleaned[start..end] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    let cleaned = String::from_utf8_lossy(&cleaned);
    let cleaned_bytes = cleaned.as_bytes();

    let mut pos = 0usize;
    let mut depth = 0u8;
    let mut block_start = 0usize;

    while pos < cleaned_bytes.len() {
        match cleaned_bytes[pos] {
            b'{' => {
                if depth == 0 {
                    block_start = pos;
                    let prelude = cleaned[..pos].rsplit(|c| c == ';' || c == '}' || c == '{').next().unwrap_or("");
                    let prelude_trim = prelude.trim();
                    if !prelude_trim.is_empty() && prelude_trim != ":root" {
                        let off = pos.saturating_sub(prelude.len());
                        if prelude_trim.starts_with('@') {
                            warn(text, off, prelude_trim, "@rules are not supported");
                        } else {
                            warn(text, off, prelude_trim, "only :root rules are supported");
                        }
                        // Skip this block entirely.
                        let mut end = pos + 1;
                        let mut local_depth = 1u8;
                        while end < cleaned_bytes.len() && local_depth > 0 {
                            match cleaned_bytes[end] {
                                b'{' => local_depth += 1,
                                b'}' => local_depth -= 1,
                                _ => {}
                            }
                            end += 1;
                        }
                        pos = end;
                        continue;
                    }
                    depth = 1;
                    block_start = pos + 1;
                    pos += 1;
                } else {
                    depth += 1;
                    pos += 1;
                }
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                }
                block_start = pos + 1;
                pos += 1;
            }
            b';' if depth == 0 => {
                let stmt = cleaned[block_start..pos].trim();
                if !stmt.is_empty() {
                    if stmt.starts_with('@') {
                        warn(text, block_start, stmt, "@rules are not supported");
                    } else if !stmt.starts_with(':') {
                        warn(text, block_start, stmt, "only :root rules are supported");
                    }
                }
                block_start = pos + 1;
                pos += 1;
            }
            b';' => {
                parse_declaration(text, &cleaned, block_start, pos, &mut colors);
                block_start = pos + 1;
                pos += 1;
            }
            _ => pos += 1,
        }
    }

    if depth > 0 {
        parse_declaration(
            text,
            &cleaned,
            block_start,
            cleaned.len(),
            &mut colors,
        );
    } else {
        let stmt = cleaned[block_start..].trim();
        if !stmt.is_empty() && !stmt.starts_with(':') && !stmt.starts_with('{') {
            if stmt.starts_with('@') {
                warn(text, block_start, stmt, "@rules are not supported");
            } else {
                warn(text, block_start, stmt, "only :root rules are supported");
            }
        }
    }

    Theme {
        name: meta.name,
        author: meta.author,
        colors,
    }
}

fn parse_declaration(
    original: &str,
    cleaned: &str,
    start: usize,
    end: usize,
    colors: &mut Vec<(String, u32)>,
) {
    let raw = &cleaned[start..end];
    let decl = raw.trim();
    if decl.is_empty() || decl.starts_with('@') || decl.starts_with("{") {
        return;
    }
    // Find the declaration's real offset (skipping leading whitespace).
    let lead = raw.len() - raw.trim_start().len();
    let off = start + lead;
    let Some(colon) = decl.find(':') else {
        warn(original, off, decl, "only --variables are supported");
        return;
    };
    let name = decl[..colon].trim();
    if !name.starts_with("--") {
        warn(original, off, decl, "only --variables are supported");
        return;
    }
    let value = decl[colon + 1..].trim();
    match parse_color(value) {
        Some(color) => colors.push((name[2..].to_string(), color)),
        None => warn(
            original,
            off,
            decl,
            "expected a color like #rrggbb or #rrggbbaa",
        ),
    }
}

/// Locate the two `SemanticColors` lookup functions and (if found) hook them.
/// On current Phoenix builds there are no direct code references, which is
/// reported the same way the v1.0.0 payload did.
pub fn apply_recolor(base: *const u8, image: &Image, theme: &Theme) -> bool {
    if theme.colors.is_empty() {
        log("no colors to apply");
        return true;
    }

    const TOKENS: [&str; 3] = ["background-base-lowest", "background-brand", "text-default"];
    let mut per_token: Vec<(&str, usize, usize, BTreeSet<(u32, u32)>)> = Vec::new();

    for token in TOKENS {
        let mut occurrences: Vec<u64> = Vec::new();
        for section in &image.sections {
            if section.is_executable() {
                continue;
            }
            let start = unsafe { base.add(section.va as usize) };
            let slice = unsafe { std::slice::from_raw_parts(start, section.vsize as usize) };
            for pos in memchr::memmem::find_iter(slice, token.as_bytes()) {
                occurrences.push(start as u64 + pos as u64);
            }
        }
        let hits = occurrences.len();

        let mut funcs = BTreeSet::new();
        for section in &image.sections {
            if !section.is_executable() {
                continue;
            }
            let start = unsafe { base.add(section.va as usize) };
            let slice = unsafe { std::slice::from_raw_parts(start, section.vsize as usize) };
            for i in memchr::memchr_iter(0x8d, slice) {
                if i == 0 || i + 6 > slice.len() {
                    continue;
                }
                let rex = slice[i - 1];
                if rex | 4 != 0x4c {
                    continue;
                }
                let modrm = slice[i + 1];
                if modrm & 0xc7 != 5 {
                    continue;
                }
                let disp = i32::from_le_bytes([slice[i + 2], slice[i + 3], slice[i + 4], slice[i + 5]]);
                let end_va = start as u64 + i as u64 + 6;
                let target = end_va.wrapping_add(disp as i64 as u64);
                if occurrences.iter().any(|&occ| occ == target) {
                    let instr_va = start as u64 + i as u64 - 1;
                    let rva = (instr_va - base as u64) as u32;
                    if let Some(f) = image.function_of(rva) {
                        funcs.insert(f);
                    }
                }
            }
        }
        per_token.push((token, hits, funcs.len(), funcs));
    }

    let mut common: BTreeSet<(u32, u32)> = BTreeSet::new();
    if let Some((_, _, _, first)) = per_token.first() {
        common = first.clone();
        for (_, _, _, funcs) in per_token.iter().skip(1) {
            common = common.intersection(funcs).copied().collect();
        }
    }

    let tuples: Vec<(&str, usize, usize)> = per_token
        .iter()
        .map(|(tok, hits, loaders, _)| (*tok, *hits, *loaders))
        .collect();
    let candidates: Vec<u64> = common.iter().map(|(begin, _)| *begin as u64).collect();

    if common.is_empty() {
        log(&format!(
            "failed: could not locate SemanticColors::get and get_mut, among {:?}, with (token, hits, loaders) {:?}",
            candidates, tuples
        ));
        return false;
    }

    // Classify candidates by "loader" instructions and require exactly two:
    // one function without loads (get_mut, returns a colour slot pointer) and
    // one with loads (get, returns Option<Color>).
    let mut scored: Vec<(usize, u32)> = common
        .iter()
        .map(|&(begin, end)| (count_loaders(base, begin, end), begin))
        .collect();
    scored.sort_unstable();

    if scored.len() == 2 && scored[0].0 == 0 && scored[1].0 != 0 {
        let get_mut_rva = scored[0].1;
        let get_rva = scored[1].1;
        log(&format!(
            "get = 0x{:x}, get_mut = 0x{:x}",
            base as usize + get_rva as usize,
            base as usize + get_mut_rva as usize
        ));
        return install_hooks(base, get_rva, get_mut_rva, theme);
    }

    log(&format!(
        "failed: could not locate SemanticColors::get and get_mut, among {:?}, with (token, hits, loaders) {:?}",
        candidates, tuples
    ));
    false
}

fn count_loaders(base: *const u8, begin: u32, end: u32) -> usize {
    if end <= begin {
        return 0;
    }
    let code = unsafe { std::slice::from_raw_parts(base.add(begin as usize), (end - begin) as usize) };
    let ip = base as u64 + begin as u64;
    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut count = 0usize;
    while decoder.can_decode() {
        let insn = decoder.decode();
        let op0 = insn.op_kind(0);
        let op1 = insn.op_kind(1);
        if op0 == OpKind::Register && op1 == OpKind::Memory {
            count += 1;
        }
    }
    count
}

type GetFn = unsafe fn(usize, *const u8, usize) -> Option<u32>;
type GetMutFn = unsafe fn(usize, *const u8, usize) -> *mut u32;

static GET_ORIGINAL: Mutex<usize> = Mutex::new(0);
static GET_MUT_ORIGINAL: Mutex<usize> = Mutex::new(0);
static ACTIVE_THEME: Mutex<Option<Theme>> = Mutex::new(None);
static DETOURS: Mutex<Vec<RawDetour>> = Mutex::new(Vec::new());

unsafe fn get_hook(this: usize, name_ptr: *const u8, name_len: usize) -> Option<u32> {
    let original: GetFn = std::mem::transmute(*GET_ORIGINAL.lock().unwrap());
    let result = original(this, name_ptr, name_len);
    let Some(old) = result else { return result };
    let Ok(name) = std::str::from_utf8(std::slice::from_raw_parts(name_ptr, name_len)) else {
        return result;
    };
    let Some(new) = ACTIVE_THEME
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|theme| theme.color(name))
    else {
        return result;
    };
    log(&format!("recolored {name}: 0x{old:08x} -> 0x{new:08x}"));
    Some(new)
}

unsafe fn get_mut_hook(this: usize, name_ptr: *const u8, name_len: usize) -> *mut u32 {
    let original: GetMutFn = std::mem::transmute(*GET_MUT_ORIGINAL.lock().unwrap());
    let slot = original(this, name_ptr, name_len);
    if slot.is_null() {
        return slot;
    }
    let Ok(name) = std::str::from_utf8(std::slice::from_raw_parts(name_ptr, name_len)) else {
        return slot;
    };
    let Some(theme) = ACTIVE_THEME.lock().unwrap().clone() else {
        return slot;
    };
    let Some(new) = theme.color(name) else {
        return slot;
    };
    let old = *slot;
    *slot = new;
    log(&format!("recolored (slot): 0x{old:08x} -> 0x{new:08x}"));
    slot
}

fn install_hooks(base: *const u8, get_rva: u32, get_mut_rva: u32, theme: &Theme) -> bool {
    *ACTIVE_THEME.lock().unwrap() = Some(theme.clone());
    let get_target = (base as usize + get_rva as usize) as *const ();
    let get_mut_target = (base as usize + get_mut_rva as usize) as *const ();

    let get_detour = match unsafe { RawDetour::new(get_target, get_hook as *const ()) } {
        Ok(detour) => detour,
        Err(err) => {
            log(&format!("failed: a hook: {err}"));
            return false;
        }
    };
    let get_mut_detour = match unsafe { RawDetour::new(get_mut_target, get_mut_hook as *const ()) } {
        Ok(detour) => detour,
        Err(err) => {
            log(&format!("failed: a hook: {err}"));
            return false;
        }
    };

    if let Err(err) = unsafe { get_detour.enable() } {
        log(&format!("failed: a hook: {err}"));
        return false;
    }
    if let Err(err) = unsafe { get_mut_detour.enable() } {
        log(&format!("failed: a hook: {err}"));
        return false;
    }
    *GET_ORIGINAL.lock().unwrap() = get_detour.trampoline() as *const () as usize;
    *GET_MUT_ORIGINAL.lock().unwrap() = get_mut_detour.trampoline() as *const () as usize;
    let mut detours = DETOURS.lock().unwrap();
    detours.push(get_detour);
    detours.push(get_mut_detour);
    true
}
