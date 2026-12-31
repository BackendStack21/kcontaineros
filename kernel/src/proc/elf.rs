//! ELF64 static (`ET_EXEC`) and static-PIE (`ET_DYN`) AArch64 executable loader,
//! `#!` shebang script support, strict W^X enforcement, ASLR, W^X sigreturn trampoline,
//! and full Linux AArch64 initial stack (`argc/argv/envp/auxv` with `AT_RANDOM`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::arch::mmu::{self, USER_RX};
use crate::errno::{KResult, E2BIG, ENOEXEC, ENOMEM};
use crate::mm::frame;
use crate::mm::vma::{
    AddressSpace, DEFAULT_STACK_LIMIT, MAX_STACK_LIMIT, PROT_EXEC, PROT_READ, PROT_WRITE,
    USER_STACK_INIT, USER_STACK_TOP_BASE,
};
use crate::proc::signal::{SIGRETURN_CODE, SIGRETURN_TRAMPOLINE_VA};
use crate::sync::{checked_align_up, pa_to_va, MMAP_MIN_ADDR, PAGE_SIZE};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_PHDR: u32 = 6;
const PT_GNU_STACK: u32 = 0x6474_e551;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

// Linux AArch64 Auxiliary Vector (auxv) tags
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

/// Default PIE load base (ASLR-randomized upward by up to 256 MiB).
const PIE_BASE_DEFAULT: u64 = 0x0000_0055_0000_0000;
/// Lower bound of reserved high user VA region (max stack + max ASLR jitter + guard + sigreturn trampoline).
const RESERVED_HIGH_FLOOR: u64 =
    USER_STACK_TOP_BASE - MAX_STACK_LIMIT - 1024 * (PAGE_SIZE as u64) - PAGE_SIZE as u64;

pub struct LoadedElf {
    pub entry: u64,
    pub sp: u64,
}

pub struct ExecCreds {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

#[inline]
fn le16(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn le32(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn le64(d: &[u8], off: usize) -> Option<u64> {
    let b = d.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Check if `data` starts with a `#!` shebang script; if so, return `(interp, opt_arg)`.
pub fn parse_shebang(data: &[u8]) -> Option<(String, Option<String>)> {
    if !data.starts_with(b"#!") {
        return None;
    }
    let scan_end = data.len().min(256);
    let line_end = data[..scan_end]
        .iter()
        .position(|&b| b == b'\n' || b == b'\0')
        .unwrap_or(scan_end);
    let line = core::str::from_utf8(&data[2..line_end]).ok()?.trim_ascii();
    if line.is_empty() {
        return None;
    }
    let (interp, rest) = match line.bytes().position(|b| b == b' ' || b == b'\t') {
        Some(i) => (&line[..i], Some(&line[i + 1..])),
        None => (line, None),
    };
    if interp.is_empty() {
        return None;
    }
    let opt_arg = rest
        .map(|s| s.trim_ascii())
        .filter(|s| !s.is_empty())
        .map(String::from);
    Some((String::from(interp), opt_arg))
}

/// Load an ELF64 AArch64 static or static-PIE binary into `aspace` and construct the
/// 16-byte-aligned Linux initial user stack with `argc`, `argv`, `envp`, and `auxv`.
pub fn load_elf_into(
    aspace: &mut AddressSpace,
    data: &[u8],
    exec_path: &str,
    argv: &[String],
    envp: &[String],
    creds: &ExecCreds,
    stack_limit: u64,
) -> KResult<LoadedElf> {
    // ELF64 little-endian AArch64 validation.
    if data.len() < 64 || &data[0..6] != b"\x7fELF\x02\x01" {
        return Err(ENOEXEC);
    }
    let e_type = le16(data, 16).ok_or(ENOEXEC)?;
    let e_machine = le16(data, 18).ok_or(ENOEXEC)?;
    if (e_type != ET_EXEC && e_type != ET_DYN) || e_machine != EM_AARCH64 {
        return Err(ENOEXEC);
    }

    let e_entry = le64(data, 24).ok_or(ENOEXEC)?;
    let e_phoff = usize::try_from(le64(data, 32).ok_or(ENOEXEC)?).map_err(|_| ENOEXEC)?;
    let e_phentsize = le16(data, 54).ok_or(ENOEXEC)? as usize;
    let e_phnum = le16(data, 56).ok_or(ENOEXEC)? as usize;
    if e_phentsize < 56 || e_phnum == 0 || e_phnum > 128 {
        return Err(ENOEXEC);
    }

    // ASLR load bias for static PIE (`ET_DYN`).
    let load_bias: u64 = if e_type == ET_DYN {
        let rand_pages = (crate::sec::rng::next_u64() & 0xFFFF) * PAGE_SIZE as u64;
        PIE_BASE_DEFAULT + rand_pages
    } else {
        0
    };

    // Pass 1: validate ALL program headers and pre-sum PT_LOAD pages against free RAM
    // before allocating a single user frame.
    let mut phdr_vaddr: Option<u64> = None;
    let mut first_load_vaddr: Option<u64> = None;
    let mut first_load_off: u64 = 0;
    let mut highest_end: u64 = 0;
    let mut entry_in_exec = false;
    let mut total_load_pages: u64 = 0;
    let entry = load_bias.checked_add(e_entry).ok_or(ENOEXEC)?;

    for i in 0..e_phnum {
        let ph = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or(ENOEXEC)?)
            .ok_or(ENOEXEC)?;
        if ph.checked_add(56).ok_or(ENOEXEC)? > data.len() {
            return Err(ENOEXEC);
        }
        let p_type = le32(data, ph).ok_or(ENOEXEC)?;
        let p_flags = le32(data, ph + 4).ok_or(ENOEXEC)?;
        let p_offset = le64(data, ph + 8).ok_or(ENOEXEC)?;
        let p_vaddr = le64(data, ph + 16).ok_or(ENOEXEC)?;
        let p_filesz = le64(data, ph + 32).ok_or(ENOEXEC)?;
        let p_memsz = le64(data, ph + 40).ok_or(ENOEXEC)?;

        match p_type {
            PT_INTERP => {
                // Dynamic linker binaries unsupported in Tier-1 (use static or static-PIE).
                return Err(ENOEXEC);
            }
            PT_PHDR => {
                phdr_vaddr = Some(load_bias.checked_add(p_vaddr).ok_or(ENOEXEC)?);
            }
            PT_GNU_STACK => {
                // PaX hardening: always ignore PF_X on PT_GNU_STACK (stack is strictly NX).
            }
            PT_LOAD => {
                if p_filesz > p_memsz {
                    return Err(ENOEXEC);
                }
                // Strict W^X: reject segments that are both writable and executable.
                if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                    return Err(ENOEXEC);
                }
                let off_usize = usize::try_from(p_offset).map_err(|_| ENOEXEC)?;
                let filesz_usize = usize::try_from(p_filesz).map_err(|_| ENOEXEC)?;
                let _ = data
                    .get(off_usize..off_usize.checked_add(filesz_usize).ok_or(ENOEXEC)?)
                    .ok_or(ENOEXEC)?;

                let seg_va = load_bias.checked_add(p_vaddr).ok_or(ENOEXEC)?;
                let seg_end = seg_va.checked_add(p_memsz).ok_or(ENOEXEC)?;
                let seg_page_start = crate::sync::align_down(seg_va, PAGE_SIZE as u64);
                let seg_end_aligned =
                    checked_align_up(seg_end, PAGE_SIZE as u64).ok_or(ENOEXEC)?;
                // Reject segments below MMAP_MIN_ADDR or overlapping the reserved stack/sigreturn window.
                if seg_va < MMAP_MIN_ADDR || seg_end_aligned > RESERVED_HIGH_FLOOR {
                    return Err(ENOEXEC);
                }
                if p_memsz > 0 {
                    let seg_pages = (seg_end_aligned - seg_page_start) / PAGE_SIZE as u64;
                    total_load_pages = total_load_pages.checked_add(seg_pages).ok_or(ENOMEM)?;
                }
                if first_load_vaddr.is_none() {
                    first_load_vaddr = Some(seg_va);
                    first_load_off = p_offset;
                }
                if seg_end > highest_end {
                    highest_end = seg_end;
                }
                if (p_flags & PF_X) != 0 && entry >= seg_va && entry < seg_end {
                    entry_in_exec = true;
                }
            }
            _ => {}
        }
    }

    if !entry_in_exec || highest_end == 0 {
        return Err(ENOEXEC);
    }

    // Reserve headroom for initial stack + sigreturn trampoline + page tables.
    let stack_pages = USER_STACK_INIT / PAGE_SIZE as u64;
    let needed_bytes = total_load_pages
        .saturating_add(stack_pages + 4)
        .saturating_mul(PAGE_SIZE as u64);
    if needed_bytes > frame::stats().1 as u64 {
        return Err(ENOMEM);
    }

    // Pass 2: map validated PT_LOAD segments.
    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        let p_type = le32(data, ph).ok_or(ENOEXEC)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = le32(data, ph + 4).ok_or(ENOEXEC)?;
        let p_offset = le64(data, ph + 8).ok_or(ENOEXEC)? as usize;
        let p_vaddr = le64(data, ph + 16).ok_or(ENOEXEC)?;
        let p_filesz = le64(data, ph + 32).ok_or(ENOEXEC)? as usize;
        let p_memsz = le64(data, ph + 40).ok_or(ENOEXEC)?;
        let seg_va = load_bias + p_vaddr;
        let file_slice = &data[p_offset..p_offset + p_filesz];

        let mut prot = 0u32;
        if (p_flags & PF_R) != 0 {
            prot |= PROT_READ;
        }
        if (p_flags & PF_W) != 0 {
            prot |= PROT_WRITE;
        }
        if (p_flags & PF_X) != 0 {
            prot |= PROT_EXEC;
        }
        aspace.map_elf_segment(seg_va, p_memsz, file_slice, prot)?;
    }

    // Set brk right after highest ELF segment (with ASLR jitter) and verify brk_start < mmap_top.
    let brk_base = checked_align_up(highest_end, PAGE_SIZE as u64).ok_or(ENOEXEC)?;
    aspace.init_brk(brk_base)?;

    // Map the 1-page W^X-safe `rt_sigreturn` trampoline (`USER_RX`), freeing on OOM.
    let tramp_pa = frame::alloc_frame().ok_or(ENOMEM)?;
    unsafe {
        core::ptr::copy_nonoverlapping(
            SIGRETURN_CODE.as_ptr(),
            pa_to_va(tramp_pa) as *mut u8,
            SIGRETURN_CODE.len(),
        );
    }
    if let Err(e) = aspace.pt.map_page(SIGRETURN_TRAMPOLINE_VA, tramp_pa, USER_RX) {
        frame::free_frame(tramp_pa);
        return Err(e);
    }

    // Map ASLR-randomized user stack (`USER_RW`, guard page below `stack_top - limit`).
    let stack_jitter = (crate::sec::rng::next_u64() & 0x3FF) * PAGE_SIZE as u64;
    let stack_top = USER_STACK_TOP_BASE - stack_jitter;
    let limit = if stack_limit == 0 {
        DEFAULT_STACK_LIMIT
    } else {
        stack_limit
    };
    aspace.map_stack(stack_top, USER_STACK_INIT, limit)?;

    // Compute AT_PHDR if PT_PHDR was absent (common in static PIE).
    let at_phdr = phdr_vaddr.unwrap_or_else(|| {
        first_load_vaddr
            .map(|va| va.wrapping_sub(first_load_off).wrapping_add(e_phoff as u64))
            .unwrap_or(0)
    });

    // Build Linux AArch64 initial stack layout (argc, argv[], NULL, envp[], NULL, auxv[], strings).
    let sp = build_initial_stack(
        aspace,
        stack_top,
        exec_path,
        argv,
        envp,
        creds,
        at_phdr,
        e_phentsize as u64,
        e_phnum as u64,
        entry,
    )?;

    // Synchronize I-cache for newly written executable ELF pages and sigreturn trampoline.
    mmu::ic_iallu();

    Ok(LoadedElf { entry, sp })
}

#[allow(clippy::too_many_arguments)]
fn build_initial_stack(
    aspace: &mut AddressSpace,
    stack_top: u64,
    exec_path: &str,
    argv: &[String],
    envp: &[String],
    creds: &ExecCreds,
    at_phdr: u64,
    at_phent: u64,
    at_phnum: u64,
    at_entry: u64,
) -> KResult<u64> {
    // Small sub-page random stack alignment jitter (0..240 bytes, 16B aligned) for extra ASLR.
    let sub_jitter = (crate::sec::rng::next_u64() & 0xF) * 16;
    let mut sp = stack_top - sub_jitter;

    let push_bytes = |aspace: &mut AddressSpace, sp: &mut u64, bytes: &[u8]| -> KResult<u64> {
        let new_sp = sp.checked_sub(bytes.len() as u64).ok_or(E2BIG)?;
        if new_sp < aspace.stack_bottom {
            return Err(E2BIG);
        }
        if !bytes.is_empty() {
            mmu::copy_to_user(aspace, new_sp, bytes)?;
        }
        *sp = new_sp;
        Ok(new_sp)
    };

    // Newly mapped stack frames are guaranteed zeroed: reserve 1 already-zero NUL byte
    // and copy `s.as_bytes()` directly without allocating a temporary heap `Vec<u8>`.
    let push_cstr = |aspace: &mut AddressSpace, sp: &mut u64, s: &str| -> KResult<u64> {
        let nul_sp = sp.checked_sub(1).ok_or(E2BIG)?;
        if nul_sp < aspace.stack_bottom {
            return Err(E2BIG);
        }
        *sp = nul_sp;
        push_bytes(aspace, sp, s.as_bytes())
    };

    // 1. Push AT_EXECFN string, AT_PLATFORM ("aarch64"), and 16 CSPRNG bytes for AT_RANDOM.
    let execfn_ptr = push_cstr(aspace, &mut sp, exec_path)?;
    let platform_ptr = push_cstr(aspace, &mut sp, "aarch64")?;
    let mut rand_bytes = [0u8; 16];
    crate::sec::rng::fill_bytes(&mut rand_bytes);
    let random_res = push_bytes(aspace, &mut sp, &rand_bytes);
    crate::sync::zero_slice_volatile(&mut rand_bytes);
    let random_ptr = random_res?;

    // 2. Push envp strings and argv strings.
    let mut env_ptrs = Vec::with_capacity(envp.len());
    for e in envp.iter().rev() {
        env_ptrs.push(push_cstr(aspace, &mut sp, e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(aspace, &mut sp, a)?);
    }
    arg_ptrs.reverse();

    // 3. Construct auxv pairs.
    let auxv: [(u64, u64); 16] = [
        (AT_PHDR, at_phdr),
        (AT_PHENT, at_phent),
        (AT_PHNUM, at_phnum),
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_BASE, 0),
        (AT_FLAGS, 0),
        (AT_ENTRY, at_entry),
        (AT_UID, creds.uid as u64),
        (AT_EUID, creds.euid as u64),
        (AT_GID, creds.gid as u64),
        (AT_EGID, creds.egid as u64),
        (AT_PLATFORM, platform_ptr),
        (AT_HWCAP, 0x3), // FP | ASIMD
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
    ];
    let auxv_tail: [(u64, u64); 2] = [(AT_EXECFN, execfn_ptr), (AT_NULL, 0)];

    // 4. Compute exact word count so final `sp` (pointing at `argc`) is 16-byte aligned!
    let words: usize = 1 // argc
        + arg_ptrs.len() + 1 // argv + NULL
        + env_ptrs.len() + 1 // envp + NULL
        + (auxv.len() + auxv_tail.len()) * 2;
    let total_bytes = (words as u64) * 8;
    sp = (sp - total_bytes) & !15u64;
    if sp < aspace.stack_bottom {
        return Err(E2BIG);
    }

    // 5. Serialize word array to user stack.
    let mut table = Vec::with_capacity(words);
    table.push(arg_ptrs.len() as u64);
    for p in arg_ptrs {
        table.push(p);
    }
    table.push(0);
    for p in env_ptrs {
        table.push(p);
    }
    table.push(0);
    for (k, v) in auxv.iter().chain(auxv_tail.iter()) {
        table.push(*k);
        table.push(*v);
    }

    let raw = unsafe {
        core::slice::from_raw_parts(table.as_ptr() as *const u8, table.len() * 8)
    };
    mmu::copy_to_user(aspace, sp, raw)?;

    Ok(sp)
}
