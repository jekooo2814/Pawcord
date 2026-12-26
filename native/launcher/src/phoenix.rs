//! Phoenix discovery and first-install download (manifest -> distro tar).

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::log;

const MANIFEST_URL: &str =
    "https://updates.discord.com/distributions/phoenix/manifests/latest?channel=stable&platform=win&arch=x64";
const DISCORD_EXE: &str = "Discord.exe";

#[derive(Deserialize)]
struct Manifest {
    full: Package,
}

#[derive(Deserialize)]
struct Package {
    host_version: Vec<u32>,
    package_sha256: String,
    package_size: Option<u64>,
    url: String,
}

fn version_of(dir_name: &str) -> Option<Vec<u64>> {
    let rest = dir_name.strip_prefix("phoenix-")?;
    let mut out = Vec::new();
    for part in rest.split('.') {
        out.push(part.parse().ok()?);
    }
    (!out.is_empty()).then_some(out)
}

fn compare_versions(a: &[u64], b: &[u64]) -> Ordering {
    a.iter().cmp(b.iter())
}

pub fn find(local: &Path) -> Option<PathBuf> {
    let roots = [local.join("Discord"), local.join("Pawcord")];
    log(&format!(
        "looking for Phoenix in {} and {}",
        roots[0].display(),
        roots[1].display()
    ));

    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for root in &roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(version) = version_of(name) else {
                continue;
            };
            let exe = entry.path().join(DISCORD_EXE);
            if !exe.is_file() {
                continue;
            }
            if best
                .as_ref()
                .map_or(true, |(cur, _)| compare_versions(&version, cur) == Ordering::Greater)
            {
                best = Some((version, exe));
            }
        }
    }
    best.map(|(_, exe)| exe)
}

pub fn download(local: &Path) -> Result<PathBuf, String> {
    log("no Phoenix found, downloading it from Discord (about 200 MB)");

    let response = ureq::get(MANIFEST_URL)
        .timeout(std::time::Duration::from_secs(60))
        .call()
        .map_err(|e| format!("Discord's manifest isn't as expected: {e}"))?;
    let manifest: Manifest = serde_json::from_reader(response.into_reader())
        .map_err(|e| format!("Discord's manifest isn't as expected: {e}"))?;

    let pkg = manifest.full;
    let version = pkg
        .host_version
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".");
    let root = local.join("Discord");
    fs::create_dir_all(&root).map_err(|e| format!("could not create {}: {e}", root.display()))?;

    let part = root.join("phoenix.part");
    let distro = root.join("phoenix.distro");

    let response = ureq::get(&pkg.url)
        .timeout(std::time::Duration::from_secs(3600))
        .call()
        .map_err(|e| format!("could not download Phoenix: {e}"))?;
    let mut reader = response.into_reader();
    let mut file = File::create(&part)
        .map_err(|e| format!("could not create {}: {e}", part.display()))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("could not download Phoenix: {e}"))?;
        if n == 0 {
            break;
        }
        hasher
            .update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| format!("could not write {}: {e}", part.display()))?;
        total += n as u64;
    }
    drop(file);

    let digest = format!("{:x}", hasher.finalize());
    let size_ok = pkg.package_size.map_or(true, |want| want == total);
    if !size_ok || !digest.eq_ignore_ascii_case(&pkg.package_sha256) {
        let _ = fs::remove_file(&part);
        return Err("the download doesn't match the manifest".into());
    }

    fs::rename(&part, &distro)
        .map_err(|e| format!("could not move {}: {e}", part.display()))?;

    let staging = root.join(format!("phoenix-{version}.tmp"));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)
        .map_err(|e| format!("could not create {}: {e}", staging.display()))?;

    let extracted = extract_distro(&distro, &staging);
    let _ = fs::remove_file(&distro);
    extracted?;

    let dest = root.join(format!("phoenix-{version}"));
    let _ = fs::remove_dir_all(&dest);
    fs::rename(&staging, &dest)
        .map_err(|e| format!("could not install Phoenix in {}: {e}", dest.display()))?;

    let exe = dest.join(DISCORD_EXE);
    if !exe.is_file() {
        return Err("the downloaded package does not contain Discord.exe".into());
    }
    Ok(exe)
}

fn extract_distro(archive_path: &Path, dest: &Path) -> Result<(), String> {
    let file = File::open(archive_path)
        .map_err(|e| format!("could not open {}: {e}", archive_path.display()))?;
    let mut archive = tar::Archive::new(file);
    let entries = archive
        .entries()
        .map_err(|e| format!("could not read the Phoenix package: {e}"))?;

    for entry in entries {
        let mut entry = entry.map_err(|e| format!("could not read the Phoenix package: {e}"))?;
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            return Err("the package has a link in it".into());
        }
        let path = entry
            .path()
            .map_err(|e| format!("could not read a package path: {e}"))?
            .into_owned();
        if path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err("the package writes outside its folder".into());
        }
        if !(kind.is_file() || kind.is_dir()) {
            continue;
        }
        entry
            .unpack_in(dest)
            .map_err(|e| format!("could not extract {}: {e}", path.display()))?;
    }
    Ok(())
}

// Keep the import of io used on all Windows builds.
#[allow(dead_code)]
fn _io_error(e: io::Error) -> String {
    e.to_string()
}
