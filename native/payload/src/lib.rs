//! Pawcord payload: loaded into the Discord Phoenix process by `launcher.exe`.
//!
//! Reconstructed from the shipped `payload.dll` (REA + Ghidra) with the same
//! file layout contract used by `pawcord-auto.py`:
//! the gate RVA is written over the placeholder bytes in `PAWCORD_GATE_STUB`.

mod entry;
mod locate;
mod recolor;
mod scan;

pub use entry::DllMain;


