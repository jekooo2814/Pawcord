//! Reads the optional `%LOCALAPPDATA%\Pawcord\theme.css`.
//!
//! The v1.0.0 binary also contains an in-memory colour recolour engine
//! (`recolor.rs` in the original build). That engine needs iced-x86 code
//! analysis of Discord's `SemanticColors` lookups and is not reproduced in
//! this reconstruction; theme files are parsed and reported so the failure
//! mode matches, but the client palette is left unchanged.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::entry::log;

pub fn load_and_report(config_dir: &Path) -> usize {
    let path = config_dir.join("theme.css");
    match fs::read_to_string(&path) {
        Err(err) => {
            log(&format!("no theme: {}: {}", path.display(), err));
            log("no colors to apply");
            0
        }
        Ok(text) => {
            let colors = parse_colors(&text);
            if colors.is_empty() {
                log("no colors to apply");
            } else {
                log(&format!(
                    "theme: {} colors (colour injection is unavailable in this reconstructed build)",
                    colors.len()
                ));
            }
            colors.len()
        }
    }
}

fn parse_colors(text: &str) -> BTreeMap<String, String> {
    let mut colors = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("--") {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().trim_end_matches(';').trim();
        if !value.is_empty() {
            colors.insert(name.trim().to_string(), value.to_string());
        }
    }
    colors
}
