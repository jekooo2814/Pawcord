//! Locating the `phoenix-app-access` evaluator.
//!
//! The Python launcher rewrites the last four bytes of `STUB_MARKER`'s slot in
//! the DLL file with the evaluator RVA found in the installed Phoenix build.
//! Keeping the marker as data means the patcher does not depend on compiler
//! code generation or a fixed file offset.

#[allow(dead_code)]
pub const STUB_MARKER: [u8; 11] = [
    0x48, 0xc7, 0x01, 0xfe, 0xff, 0xff, 0xff, 0x48, 0xc7, 0x41, 0x08,
];

/// `mov qword ptr [rcx], -2; mov qword ptr [rcx + 8], <RVA>; ret`
///
/// `pawcord-auto.py` locates `STUB_MARKER` and replaces bytes 11..15 with the
/// little-endian RVA. The default `0xFEFEFEFE` means "not patched".
#[used]
#[no_mangle]
#[link_section = ".rdata"]
pub static PAWCORD_GATE_STUB: [u8; 16] = [
    0x48, 0xc7, 0x01, 0xfe, 0xff, 0xff, 0xff, 0x48, 0xc7, 0x41, 0x08, 0xfe, 0xfe, 0xfe, 0xfe, 0xc3,
];

pub fn gate_rva() -> Option<usize> {
    // The file is patched after linking, so the compiler must not constant-fold
    // the placeholder bytes of this immutable static.
    let p = std::ptr::addr_of!(PAWCORD_GATE_STUB) as *const u8;
    let rva = u32::from_le_bytes(unsafe {
        [
            std::ptr::read_volatile(p.add(11)),
            std::ptr::read_volatile(p.add(12)),
            std::ptr::read_volatile(p.add(13)),
            std::ptr::read_volatile(p.add(14)),
        ]
    });
    if rva == 0xfe_fe_fe_fe || rva == 0 {
        None
    } else {
        Some(rva as usize)
    }
}
