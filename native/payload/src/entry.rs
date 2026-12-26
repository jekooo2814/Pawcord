use std::ffi::{c_void, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_EXECUTE_READWRITE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};

use crate::{locate, recolor, scan};

const PATCH: [u8; 3] = [0xb0, 0x01, 0xc3]; // mov al, 1; ret

static LOG: Mutex<Option<File>> = Mutex::new(None);

pub fn config_dir() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(v) => PathBuf::from(v).join("Pawcord"),
        None => PathBuf::from("Pawcord"),
    }
}

fn init_log(config: &PathBuf) {
    let _ = fs::create_dir_all(config);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(config.join("payload.log"))
        .ok();
    if let Ok(mut guard) = LOG.lock() {
        *guard = file;
    }
}

pub fn log(message: &str) {
    if let Ok(mut guard) = LOG.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{message}");
            let _ = file.flush();
        }
    }
}

unsafe fn module_path() -> PathBuf {
    let mut buf = vec![0u16; 1024];
    let len = GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 {
        return std::env::current_exe().unwrap_or_else(|_| PathBuf::from("Discord.exe"));
    }
    PathBuf::from(OsString::from_wide(&buf[..len]))
}

unsafe fn apply_gate(base: *const u8, image_size: usize) {
    let Some(rva) = locate::gate_rva() else {
        log("failed: payload.dll has no gate RVA; run pawcord-auto.py again");
        return;
    };
    if rva + PATCH.len() > image_size {
        log(&format!(
            "failed: access gate RVA 0x{rva:x} is outside the image (size 0x{image_size:x})"
        ));
        return;
    }

    let target = (base as usize + rva) as *mut u8;
    let old = unsafe { [ptr::read(target), ptr::read(target.add(1)), ptr::read(target.add(2))] };

    let mut old_protect = 0u32;
    let ok = unsafe {
        VirtualProtect(
            target as *const c_void,
            PATCH.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    };
    if ok == 0 {
        log(&format!(
            "failed: could not make the access gate writable: {}",
            std::io::Error::last_os_error()
        ));
        return;
    }

    unsafe {
        ptr::write(target, PATCH[0]);
        ptr::write(target.add(1), PATCH[1]);
        ptr::write(target.add(2), PATCH[2]);
        FlushInstructionCache(GetCurrentProcess(), target as *const c_void, PATCH.len());
    }

    let mut ignored = 0u32;
    unsafe {
        VirtualProtect(
            target as *const c_void,
            PATCH.len(),
            old_protect,
            &mut ignored,
        );
    }

    log(&format!(
        "access gate at 0x{rva:x}, bytes [{:02x}, {:02x}, {:02x}] -> [b0, 01, c3]",
        old[0], old[1], old[2]
    ));

    let now = unsafe { [ptr::read(target), ptr::read(target.add(1)), ptr::read(target.add(2))] };
    if now != PATCH {
        log("failed: the access gate did not keep the patch");
        return;
    }
    log("access check patched");
}

pub fn run() {
    let config = config_dir();
    init_log(&config);

    unsafe {
        let base = GetModuleHandleW(ptr::null_mut()) as *const u8;
        let exe = module_path();

        match scan::parse(base) {
            Ok(image) => {
                log(&format!(
                    "pawcord 0.1.0, {}, image size 0x{:x}",
                    exe.display(),
                    image.size_of_image
                ));
                log(&format!(
                    "process {}, image base 0x{:x}",
                    GetCurrentProcessId(),
                    base as usize
                ));
                log(&format!("config folder {}", config.display()));

                apply_gate(base, image.size_of_image);
                let loaded = match recolor::load_and_report(&config) {
                    Some(theme) => recolor::apply_recolor(base, &image, &theme),
                    None => {
                        log("no colors to apply");
                        true
                    }
                };
                if loaded {
                    log("loaded");
                }
            }
            Err(err) => {
                log(&format!("failed: {err}"));
            }
        }
    }

    log("end of payload startup");
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(_module: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == 1 {
        // A panic must never unwind across the loader lock / FFI boundary.
        let _ = std::panic::catch_unwind(run);
    }
    1
}
