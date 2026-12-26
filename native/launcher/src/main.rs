mod phoenix;

use std::ffi::{c_void, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, QueueUserAPC, ResumeThread, CREATE_SUSPENDED, PROCESS_INFORMATION,
    STARTUPINFOW,
};

static LOG: Mutex<Option<File>> = Mutex::new(None);

fn local_app_data() -> Result<PathBuf, String> {
    match std::env::var_os("LOCALAPPDATA") {
        Some(v) => Ok(PathBuf::from(v)),
        None => Err("LOCALAPPDATA is not set".into()),
    }
}

fn config_dir(local: &Path) -> PathBuf {
    local.join("Pawcord")
}

fn init_log(config: &Path) {
    let _ = fs::create_dir_all(config);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(config.join("launcher.log"))
        .ok();
    if let Ok(mut guard) = LOG.lock() {
        *guard = file;
    }
}

fn log(message: &str) {
    println!("{message}");
    if let Ok(mut guard) = LOG.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = writeln!(file, "{message}");
            let _ = file.flush();
        }
    }
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            log(&format!("error: {err}"));
            log(&format!("RESULT: Discord did not start: {err}"));
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32, String> {
    let local = local_app_data()?;
    let config = config_dir(&local);
    init_log(&config);
    log("pawcord launcher 0.1.0");

    let exe = match phoenix::find(&local) {
        Some(exe) => exe,
        None => phoenix::download(&local)?,
    };
    log(&format!("Discord: {}", exe.display()));

    let launcher_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let payload_src = launcher_dir.join("payload.dll");
    let payload = fs::canonicalize(&payload_src)
        .map_err(|e| format!("the payload {} is not there: {e}", payload_src.display()))?;
    let payload_len = fs::metadata(&payload)
        .map_err(|e| format!("the payload {} is not there: {e}", payload.display()))?
        .len();
    log(&format!(
        "payload: {} ({} bytes)",
        payload.display(),
        payload_len
    ));

    log("starting Discord suspended and loading the payload into it");
    let log_path = config.join("payload.log");
    let _ = fs::remove_file(&log_path);

    start_and_inject(&exe, &payload)?;
    wait_for_report(&log_path)
}

fn start_and_inject(exe: &Path, payload: &Path) -> Result<u32, String> {
    let exe_w = wide(exe.as_os_str());
    let mut cmdline: Vec<u16> = format!("\"{}\"", exe.display())
        .encode_utf16()
        .collect();
    cmdline.push(0);

    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    let created = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmdline.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            CREATE_SUSPENDED,
            ptr::null_mut(),
            ptr::null(),
            &mut si,
            &mut pi,
        )
    };
    if created == 0 {
        return Err(format!(
            "could not start Discord: {}",
            std::io::Error::last_os_error()
        ));
    }
    log(&format!(
        "  created Discord suspended, process {}",
        pi.dwProcessId
    ));

    let result = inject_into(&pi, payload);
    unsafe {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    result.map(|_| pi.dwProcessId)
}

fn inject_into(pi: &PROCESS_INFORMATION, payload: &Path) -> Result<(), String> {
    let payload_w = wide(payload.as_os_str());
    let bytes = payload_w.len() * 2;

    let remote = unsafe {
        VirtualAllocEx(
            pi.hProcess,
            ptr::null(),
            bytes,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(format!(
            "could not reserve memory in Discord: {}",
            std::io::Error::last_os_error()
        ));
    }
    log(&format!(
        "  reserved {} bytes in Discord for the payload path",
        bytes
    ));

    let written = unsafe {
        WriteProcessMemory(
            pi.hProcess,
            remote,
            payload_w.as_ptr() as *const c_void,
            bytes,
            ptr::null_mut(),
        )
    };
    if written == 0 {
        return Err(format!(
            "could not write the payload path into Discord: {}",
            std::io::Error::last_os_error()
        ));
    }
    log("  wrote the payload path into Discord");

    let kernel32: Vec<u16> = "kernel32.dll".encode_utf16().chain(std::iter::once(0)).collect();
    let module = unsafe { GetModuleHandleW(kernel32.as_ptr()) };
    if module.is_null() {
        return Err("kernel32.dll is not loaded".into());
    }
    let proc = unsafe { GetProcAddress(module, b"LoadLibraryW\0".as_ptr()) };
    let Some(proc) = proc else {
        return Err("LoadLibraryW is not exported by kernel32.dll".into());
    };
    // QueueUserAPC's callback is `void CALLBACK(ULONG_PTR)`. LoadLibraryW takes a
    // pointer in RCX, so the same address is valid as the APC routine.
    let apc: unsafe extern "system" fn(usize) = unsafe { std::mem::transmute(proc) };
    let queued = unsafe { QueueUserAPC(Some(apc), pi.hThread, remote as usize) };
    if queued == 0 {
        return Err(format!(
            "could not queue LoadLibraryW in Discord: {}",
            std::io::Error::last_os_error()
        ));
    }
    log("  queued LoadLibraryW(payload.dll) to run first in Discord");

    let resumed = unsafe { ResumeThread(pi.hThread) };
    if resumed == u32::MAX {
        return Err(format!(
            "could not resume Discord: {}",
            std::io::Error::last_os_error()
        ));
    }
    log("  resumed Discord's main thread");
    log(&format!(
        "Discord is running as process {}, waiting for the payload to report (up to 30 s)",
        pi.dwProcessId
    ));
    Ok(())
}

fn wait_for_report(log_path: &Path) -> Result<i32, String> {
    let started = Instant::now();
    let mut log_text = String::new();
    let mut seen_lines = 0usize;
    let mut finished = false;

    while started.elapsed() < Duration::from_secs(30) {
        let _ = read_log(log_path, &mut log_text, &mut seen_lines);
        if log_text.contains("end of payload startup") {
            finished = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // One last read when the loop stopped on the deadline time.
    let _ = read_log(log_path, &mut log_text, &mut seen_lines);

    let has_patch = log_text.contains("access check patched");
    let failures: Vec<&str> = log_text
        .lines()
        .filter(|line| line.contains("failed") || line.contains("Something went wrong") || line.contains("did not keep"))
        .collect();

    if has_patch {
        if failures.is_empty() {
            log("RESULT: the patch WORKED. Discord started with Pawcord loaded.");
            Ok(0)
        } else {
            log("RESULT: the access patch WORKED, but something else failed:");
            for line in &failures {
                log(&format!("  - {}", line));
            }
            Ok(1)
        }
    } else {
        log("RESULT: the patch DID NOT WORK.");
        if !finished {
            log("The payload did not report back in time, so it probably never loaded into Discord.");
            log("If Discord was already open, the new one hands over to it: close Discord completely (also from the tray) and try again.");
            log("Security software can also block payload.dll.");
        }
        if failures.is_empty() {
            log("  - the payload gave no error and no sign that it patched");
        } else {
            for line in &failures {
                log(&format!("  - {}", line));
            }
        }
        if log_text.contains("Pawcord does not know this Discord version yet") {
            log("Pawcord does not know this Discord version yet, so Discord may refuse to open Phoenix.");
        }
        Ok(1)
    }
}

fn read_log(path: &Path, whole: &mut String, seen_lines: &mut usize) -> Result<(), std::io::Error> {
    let mut file = File::open(path)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    *whole = text;
    let complete = whole.matches('\n').count();
    let lines: Vec<&str> = whole.split('\n').collect();
    if complete < *seen_lines {
        *seen_lines = complete;
    }
    for line in &lines[*seen_lines..complete] {
        if !line.is_empty() {
            log(&format!("  payload: {line}"));
        }
    }
    *seen_lines = complete;
    Ok(())
}
