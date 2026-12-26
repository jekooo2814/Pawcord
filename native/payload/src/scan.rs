//! Minimal PE32+ image parsing for the injected Phoenix process.

use std::ptr;

#[derive(Clone)]
pub struct Section {
    pub name: [u8; 8],
    pub va: u32,
    pub vsize: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
}

pub struct Image {
    pub size_of_image: usize,
    pub sections: Vec<Section>,
    pub functions: Vec<(u32, u32)>,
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
    let size_of_image = u32_at(base, opt + 56) as usize;
    let num_sections = u16_at(base, pe_off + 6) as usize;
    let opt_size = u16_at(base, pe_off + 20) as usize;
    let table = opt + opt_size;

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = table + i * 40;
        let mut name = [0u8; 8];
        ptr::copy_nonoverlapping(base.add(s), name.as_mut_ptr(), 8);
        let vsize = u32_at(base, s + 8);
        let va = u32_at(base, s + 12);
        let raw_size = u32_at(base, s + 16);
        let characteristics = u32_at(base, s + 36);
        sections.push(Section {
            name,
            va,
            vsize: if vsize == 0 { raw_size } else { vsize },
            characteristics,
        });
    }

    let mut functions = Vec::new();
    if let Some(pdata) = sections.iter().find(|s| &s.name[..5] == b".pdat") {
        let count = (pdata.vsize / 12) as usize;
        let p = base.add(pdata.va as usize);
        functions.reserve(count / 2);
        for i in 0..count {
            let e = p.add(i * 12);
            let begin = ptr::read_unaligned(e as *const u32);
            let end = ptr::read_unaligned(e.add(4) as *const u32);
            if end > begin {
                functions.push((begin, end));
            }
        }
        functions.sort_unstable();
    }

    Ok(Image {
        size_of_image,
        sections,
        functions,
    })
}

impl Image {
    pub fn function_of(&self, rva: u32) -> Option<(u32, u32)> {
        let idx = self.functions.partition_point(|&(begin, _)| begin <= rva);
        if idx == 0 {
            return None;
        }
        let f = self.functions[idx - 1];
        (rva < f.1).then_some(f)
    }
}
