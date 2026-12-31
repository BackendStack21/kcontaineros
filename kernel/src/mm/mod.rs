//! Memory management: buddy physical frame allocator, slab kernel heap, and per-process VMAs.

pub mod frame;
pub mod heap;
pub mod vma;
