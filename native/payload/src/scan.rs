//! Minimal PE32+ image validation for the process we are loaded into.

use std::ptr;

pub struct Image {
    pub size_of_image: usize,
}

unsafe fn u16_at(base: *const u8, off: usize) -> u16 {
    ptr::read_unaligned(base.add(off) as *const u16)
}

unsafe fn u32_at(base: *const u8, off: usize) -> u32 {
    ptr::read_unaligned(base.add(off) as *const u32)
}

pub unsafe fn parse(base: *const u8) -> Result<Image, &'static str> {
    if base.is_null() {
        return Err("no module base");
    }
    if u16_at(base, 0) != 0x5a4d {
        return Err("no MZ header");
    }
    let pe_off = u32_at(base, 0x3c) as usize;
    if u32_at(base, pe_off) != 0x0000_4550 {
        return Err("no PE signature");
    }
    let machine = u16_at(base, pe_off + 4);
    if machine != 0x8664 {
        return Err("not an x86-64 image");
    }
    let opt = pe_off + 24;
    if u16_at(base, opt) != 0x20b {
        return Err("not a PE32+ image");
    }
    Ok(Image {
        size_of_image: u32_at(base, opt + 56) as usize,
    })
}
