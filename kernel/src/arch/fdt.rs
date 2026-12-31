//! Flattened Device Tree (FDT / DTB) parser for QEMU `virt` ARM64.
//!
//! Bounds-checked, zero-crate parser supporting:
//! - Early zero-alloc `parse_early(dtb_va)` for RAM + initrd discovery before heap init.
//! - Full `parse_dtb(dtb_va)` producing `BootInfo` (`FdtNode` list, `bootargs`, RAM, initrd)
//!   and mixing + volatile-zeroing `/chosen/rng-seed` in place via `crate::sec::rng::mix_fdt_seed`.

use alloc::string::String;
use alloc::vec::Vec;
use crate::drivers::traits::{FdtNode, GicIrq};
use crate::sync::zero_slice_volatile;

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 16;

/// Early zero-alloc boot discovery (usable before `mm::heap::init()`).
#[derive(Copy, Clone, Debug)]
pub struct EarlyBootInfo {
    pub ram_base: u64,
    pub ram_size: u64,
    pub initrd_start: u64,
    pub initrd_end: u64,
    pub dtb_size: usize,
}

/// Full parsed Device Tree information handed from boot to subsystems & `PlatformBus`.
#[derive(Clone, Debug)]
pub struct BootInfo {
    pub ram_base: u64,
    pub ram_size: u64,
    pub initrd_start: u64,
    pub initrd_end: u64,
    pub bootargs: String,
    pub nodes: Vec<FdtNode>,
}

#[inline]
fn be32(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn be64(d: &[u8], off: usize) -> Option<u64> {
    let hi = be32(d, off)? as u64;
    let lo = be32(d, off.checked_add(4)?)? as u64;
    Some((hi << 32) | lo)
}

#[inline]
fn read_cells(d: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        1 => Some(be32(d, off)? as u64),
        2 => be64(d, off),
        _ => None,
    }
}

fn cstr(d: &[u8], off: usize) -> Option<&[u8]> {
    let rest = d.get(off..)?;
    let len = rest.iter().position(|&b| b == 0)?;
    Some(&rest[..len])
}

fn dtb_total_size(dtb_va: u64) -> Option<usize> {
    if dtb_va == 0 {
        return None;
    }
    let head = unsafe { core::slice::from_raw_parts(dtb_va as *const u8, 8) };
    if be32(head, 0)? != FDT_MAGIC {
        return None;
    }
    let sz = be32(head, 4)? as usize;
    if sz < 40 || sz > MAX_DTB_SIZE {
        return None;
    }
    Some(sz)
}

fn parse_fdt_bounds(d: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let sz = d.len();
    if sz < 40 {
        return None;
    }
    let off_struct = be32(d, 8)? as usize;
    let off_strings = be32(d, 12)? as usize;
    let size_strings = be32(d, 32)? as usize;
    let size_struct = be32(d, 36)? as usize;

    if off_struct < 40 || (off_struct & 3) != 0 || (size_struct & 3) != 0 || size_struct < 4 {
        return None;
    }
    let struct_end = off_struct.checked_add(size_struct)?;
    if struct_end > sz {
        return None;
    }
    if off_strings < 40 {
        return None;
    }
    let strings_end = off_strings.checked_add(size_strings)?;
    if strings_end > sz {
        return None;
    }
    Some((off_struct, struct_end, off_strings, strings_end))
}

/// Zero-alloc early FDT scan for RAM bounds and initrd physical addresses.
#[inline(never)]
pub fn parse_early(dtb_va: u64) -> EarlyBootInfo {
    let mut info = EarlyBootInfo {
        ram_base: 0x4000_0000,
        ram_size: 128 * 1024 * 1024,
        initrd_start: 0,
        initrd_end: 0,
        dtb_size: 0,
    };
    let Some(sz) = dtb_total_size(dtb_va) else {
        return info;
    };
    info.dtb_size = sz;
    let d = unsafe { core::slice::from_raw_parts(dtb_va as *const u8, sz) };

    let Some((struct_off, struct_end, strings_off, strings_end)) = parse_fdt_bounds(d) else {
        return info;
    };
    let struct_block = &d[..struct_end];
    let strings_block = &d[strings_off..strings_end];

    let mut p = struct_off;
    let mut depth: usize = 0;
    let mut addr_cells = [2u32; MAX_DEPTH];
    let mut size_cells = [1u32; MAX_DEPTH];
    let mut memory_active = false;
    let mut chosen_active = false;

    while let Some(tok) = be32(struct_block, p) {
        p += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let Some(name) = cstr(struct_block, p) else { break };
                let Some(next_p) = p.checked_add(name.len()).and_then(|v| v.checked_add(4)) else {
                    break;
                };
                p = next_p & !3;
                if p > struct_end {
                    break;
                }
                if depth < MAX_DEPTH {
                    let parent_ac = if depth > 0 { addr_cells[depth - 1] } else { 2 };
                    let parent_sc = if depth > 0 { size_cells[depth - 1] } else { 1 };
                    addr_cells[depth] = parent_ac;
                    size_cells[depth] = parent_sc;
                }
                depth += 1;
                if depth == 2 {
                    memory_active = name == b"memory" || name.starts_with(b"memory@");
                    chosen_active = name == b"chosen";
                }
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth < 2 {
                    memory_active = false;
                    chosen_active = false;
                }
                if depth == 0 {
                    break;
                }
            }
            FDT_PROP => {
                let (Some(len), Some(nameoff)) =
                    (be32(struct_block, p), be32(struct_block, p + 4))
                else {
                    break;
                };
                let len = len as usize;
                let Some(prop_name) = cstr(strings_block, nameoff as usize) else {
                    break;
                };
                p += 8;
                let Some(val_end) = p.checked_add(len) else { break };
                let Some(val) = struct_block.get(p..val_end) else { break };
                let Some(next_p) = val_end.checked_add(3) else { break };
                p = next_p & !3;

                if depth >= 1 && depth <= MAX_DEPTH {
                    if prop_name == b"#address-cells" {
                        if let Some(v) = be32(val, 0) {
                            addr_cells[depth - 1] = v;
                        }
                    } else if prop_name == b"#size-cells" {
                        if let Some(v) = be32(val, 0) {
                            size_cells[depth - 1] = v;
                        }
                    }
                }

                if memory_active && depth == 2 && prop_name == b"reg" {
                    let ac = addr_cells[0];
                    let sc = size_cells[0];
                    if ac <= 2 && sc <= 2 {
                        if let (Some(base), Some(size)) =
                            (read_cells(val, 0, ac), read_cells(val, (ac as usize) * 4, sc))
                        {
                            if size > 0 && base.checked_add(size).is_some() {
                                info.ram_base = base;
                                info.ram_size = size;
                            }
                        }
                    }
                } else if chosen_active && depth == 2 {
                    if prop_name == b"linux,initrd-start" {
                        info.initrd_start = match val.len() {
                            4 => be32(val, 0).unwrap_or(0) as u64,
                            8 => be64(val, 0).unwrap_or(0),
                            _ => 0,
                        };
                    } else if prop_name == b"linux,initrd-end" {
                        info.initrd_end = match val.len() {
                            4 => be32(val, 0).unwrap_or(0) as u64,
                            8 => be64(val, 0).unwrap_or(0),
                            _ => 0,
                        };
                    }
                }
            }
            FDT_NOP => {}
            FDT_END | _ => break,
        }
    }
    info
}

/// Compact zero-alloc scratch record for an open FDT node; Strings are materialized
/// only at `FDT_END_NODE` once `compatible_len > 0 && status_ok` is confirmed.
#[derive(Copy, Clone)]
struct PendingNode {
    regs: [(u64, u64); 4],
    irqs: [GicIrq; 4],
    compatible: [(u32, u32); 4],
    name: (u32, u32),
    compatible_len: u8,
    regs_len: u8,
    irqs_len: u8,
    status_ok: bool,
    active: bool,
}

impl PendingNode {
    const fn empty() -> Self {
        Self {
            regs: [(0, 0); 4],
            irqs: [GicIrq { intid: 0, flags: 0 }; 4],
            compatible: [(0, 0); 4],
            name: (0, 0),
            compatible_len: 0,
            regs_len: 0,
            irqs_len: 0,
            status_ok: true,
            active: false,
        }
    }

    fn init_active(&mut self, name_off: usize, name_len: usize) {
        self.name = (name_off as u32, name_len as u32);
        self.compatible_len = 0;
        self.regs_len = 0;
        self.irqs_len = 0;
        self.status_ok = true;
        self.active = true;
    }

    fn materialize(&self, dtb: &[u8]) -> FdtNode {
        let ns = self.name.0 as usize;
        let ne = ns + self.name.1 as usize;
        let mut compat: [Option<String>; 4] = [None, None, None, None];
        let clen = (self.compatible_len as usize).min(4);
        for i in 0..clen {
            let cs = self.compatible[i].0 as usize;
            let ce = cs + self.compatible[i].1 as usize;
            compat[i] = Some(String::from_utf8_lossy(&dtb[cs..ce]).into_owned());
        }
        FdtNode {
            name: String::from_utf8_lossy(&dtb[ns..ne]).into_owned(),
            compatible: compat,
            compatible_len: clen,
            regs: self.regs,
            regs_len: self.regs_len as usize,
            irqs: self.irqs,
            irqs_len: self.irqs_len as usize,
            status_ok: self.status_ok,
        }
    }
}

/// Full DTB parse reusing previously discovered `EarlyBootInfo` (avoids redundant early walk).
/// Call after `mm::heap::init()` and `sec::rng::init_early()`.
/// Mixes `/chosen/rng-seed` into the kernel CSPRNG and volatile-zeroes it in place.
#[inline(never)]
pub fn parse_dtb_with_early(dtb_va: u64, early: &EarlyBootInfo) -> BootInfo {
    let mut info = BootInfo {
        ram_base: early.ram_base,
        ram_size: early.ram_size,
        initrd_start: early.initrd_start,
        initrd_end: early.initrd_end,
        bootargs: String::new(),
        nodes: Vec::new(),
    };
    let Some(sz) = dtb_total_size(dtb_va) else {
        return info;
    };
    let d_mut = unsafe { core::slice::from_raw_parts_mut(dtb_va as *mut u8, sz) };

    let Some((struct_off, struct_end, strings_off, strings_end)) = parse_fdt_bounds(d_mut) else {
        return info;
    };

    let mut p = struct_off;
    let mut depth: usize = 0;
    let mut addr_cells = [2u32; MAX_DEPTH];
    let mut size_cells = [1u32; MAX_DEPTH];
    let mut cur_nodes = [PendingNode::empty(); MAX_DEPTH];
    let mut chosen_active = false;

    while let Some(tok) = be32(&d_mut[..struct_end], p) {
        p += 4;
        match tok {
            FDT_BEGIN_NODE => {
                let name_off = p;
                let Some(name_slice) = cstr(&d_mut[..struct_end], name_off) else {
                    break;
                };
                let name_len = name_slice.len();
                let is_chosen = depth == 1 && name_slice == b"chosen";
                let Some(next_p) = name_off
                    .checked_add(name_len)
                    .and_then(|v| v.checked_add(4))
                else {
                    break;
                };
                p = next_p & !3;
                if p > struct_end {
                    break;
                }

                if depth < MAX_DEPTH {
                    let parent_ac = if depth > 0 { addr_cells[depth - 1] } else { 2 };
                    let parent_sc = if depth > 0 { size_cells[depth - 1] } else { 1 };
                    addr_cells[depth] = parent_ac;
                    size_cells[depth] = parent_sc;
                    if depth >= 1 {
                        cur_nodes[depth].init_active(name_off, name_len);
                    } else {
                        cur_nodes[depth].active = false;
                    }
                }
                depth += 1;
                if depth == 2 {
                    chosen_active = is_chosen;
                }
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth < 2 {
                    chosen_active = false;
                }
                if depth < MAX_DEPTH {
                    let node = &mut cur_nodes[depth];
                    if node.active {
                        node.active = false;
                        if node.compatible_len > 0 && node.status_ok {
                            info.nodes.push(node.materialize(d_mut));
                        }
                    }
                }
                if depth == 0 {
                    break;
                }
            }
            FDT_PROP => {
                let (Some(len), Some(nameoff)) =
                    (be32(&d_mut[..struct_end], p), be32(&d_mut[..struct_end], p + 4))
                else {
                    break;
                };
                let len = len as usize;
                let Some(prop_name_bytes) =
                    cstr(&d_mut[strings_off..strings_end], nameoff as usize)
                else {
                    break;
                };
                // Copy small property name to stack so we can borrow `d_mut` mutably for rng-seed.
                let mut pname = [0u8; 64];
                let plen = prop_name_bytes.len().min(pname.len());
                pname[..plen].copy_from_slice(&prop_name_bytes[..plen]);
                let prop_name = &pname[..plen];

                p += 8;
                let val_start = p;
                let Some(val_end) = val_start.checked_add(len) else {
                    break;
                };
                if val_end > struct_end {
                    break;
                }
                let Some(next_p) = val_end.checked_add(3) else {
                    break;
                };
                p = next_p & !3;

                if chosen_active && depth == 2 && prop_name == b"rng-seed" && len > 0 {
                    let seed_slice = &mut d_mut[val_start..val_end];
                    crate::sec::rng::mix_fdt_seed(seed_slice);
                    zero_slice_volatile(seed_slice);
                    continue;
                }

                let val = &d_mut[val_start..val_end];

                if depth >= 1 && depth <= MAX_DEPTH {
                    if prop_name == b"#address-cells" {
                        if let Some(v) = be32(val, 0) {
                            addr_cells[depth - 1] = v;
                        }
                    } else if prop_name == b"#size-cells" {
                        if let Some(v) = be32(val, 0) {
                            size_cells[depth - 1] = v;
                        }
                    }
                }

                if chosen_active && depth == 2 && prop_name == b"bootargs" {
                    let trimmed = val.split(|&b| b == 0).next().unwrap_or(&[]);
                    info.bootargs = String::from_utf8_lossy(trimmed).into_owned();
                }

                if depth >= 2 && depth <= MAX_DEPTH {
                    let parent_ac = addr_cells[depth - 2];
                    let parent_sc = size_cells[depth - 2];
                    let node = &mut cur_nodes[depth - 1];
                    if node.active {
                        if prop_name == b"compatible" {
                            let mut part_start = 0usize;
                            for i in 0..=val.len() {
                                if i == val.len() || val[i] == 0 {
                                    if i > part_start && (node.compatible_len as usize) < 4 {
                                        node.compatible[node.compatible_len as usize] = (
                                            (val_start + part_start) as u32,
                                            (i - part_start) as u32,
                                        );
                                        node.compatible_len += 1;
                                    }
                                    part_start = i + 1;
                                }
                            }
                        } else if prop_name == b"status" {
                            let s = val.split(|&b| b == 0).next().unwrap_or(&[]);
                            if s != b"okay" && s != b"ok" {
                                node.status_ok = false;
                            }
                        } else if prop_name == b"reg" {
                            if parent_ac <= 2 && parent_sc <= 2 {
                                let stride = ((parent_ac + parent_sc) as usize) * 4;
                                if stride > 0 {
                                    let mut off = 0;
                                    while off + stride <= val.len()
                                        && (node.regs_len as usize) < 4
                                    {
                                        if let (Some(base), Some(size)) = (
                                            read_cells(val, off, parent_ac),
                                            read_cells(
                                                val,
                                                off + (parent_ac as usize) * 4,
                                                parent_sc,
                                            ),
                                        ) {
                                            node.regs[node.regs_len as usize] = (base, size);
                                            node.regs_len += 1;
                                        }
                                        off += stride;
                                    }
                                }
                            }
                        } else if prop_name == b"interrupts" {
                            // Standard GICv2 3-cell interrupt specifier: <type num flags>.
                            let mut off = 0;
                            while off + 12 <= val.len() && (node.irqs_len as usize) < 4 {
                                if let (Some(kind), Some(num), Some(flags)) = (
                                    be32(val, off),
                                    be32(val, off + 4),
                                    be32(val, off + 8),
                                ) {
                                    let intid = match kind {
                                        0 => num.saturating_add(32), // SPI
                                        1 => num.saturating_add(16), // PPI
                                        _ => num,
                                    };
                                    node.irqs[node.irqs_len as usize] = GicIrq { intid, flags };
                                    node.irqs_len += 1;
                                }
                                off += 12;
                            }
                        }
                    }
                }
            }
            FDT_NOP => {}
            FDT_END | _ => break,
        }
    }

    info
}

/// Full DTB parse (wrapper calling `parse_early` then `parse_dtb_with_early`).
pub fn parse_dtb(dtb_va: u64) -> BootInfo {
    let early = parse_early(dtb_va);
    parse_dtb_with_early(dtb_va, &early)
}
