//! Linux-Compatible Input Event Subsystem Bridge (`/dev/input/eventN`, `/sys/class/input/eventN`).
//!
//! Wraps any `InputDevice` (`virtio-input`, future USB HID / PS2) with zero edits
//! to VFS or syscall dispatch.
//!
//! Security & UX Invariants:
//! - Standard Linux 24-byte `struct input_event` stream (`read` + `ppoll`).
//! - `EVIOCGRAB` enforces exclusive foreground ownership (anti-keylogging).
//! - `Drop for EvdevFile` automatically releases `EVIOCGRAB` when the last `OpenFile` ref drops.

use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::drivers::traits::{InputDevice, InputEvent, InputKind};
use crate::errno::{KResult, EAGAIN, EBUSY, EINTR, EINVAL, ENODEV, ENOTTY};
use crate::fs::{devtmpfs, sysfs};
use crate::proc::sched::{has_deliverable_signal, user_write, user_write_val, WaitQueue};
use crate::sync::{zero_volatile, IrqSpinLock};
use crate::vfs::types::{FileOps, Stat, O_NONBLOCK, POLLIN, S_IFCHR, makedev};

// Linux evdev ioctl constants.
const EVIOCGVERSION: u64 = 0x8004_4501;
const EVIOCGID: u64 = 0x8008_4502;
const EVIOCGRAB: u64 = 0x4004_4590;

const EV_VERSION: u32 = 0x0100_01;

#[repr(C)]
#[derive(Copy, Clone)]
struct LinuxInputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

const MAX_INPUTS: usize = 4;

static INPUTS: IrqSpinLock<[Option<Arc<dyn InputDevice>>; MAX_INPUTS]> =
    IrqSpinLock::new([None, None, None, None]);

/// Lock-free `EVIOCGRAB` owner handle per input slot (`0` = ungrabbed).
static GRAB_HOLDERS: [AtomicU64; MAX_INPUTS] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

/// PID that acquired the active `EVIOCGRAB` per input slot (`0` = ungrabbed).
/// Ensures `on_task_exit(pid)` releases grabs even when the `EvdevFile` fd is shared across `fork()`.
static GRAB_OWNER_PIDS: [AtomicU32; MAX_INPUTS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

/// Per-slot serialization lock between `EVIOCGRAB` acquisition/release and `can_receive() + pop_events()`
/// so an ungrabbed reader can never race and steal events after a compositor acquires a grab.
static GRAB_POP_LOCKS: [IrqSpinLock<()>; MAX_INPUTS] = [
    IrqSpinLock::new(()),
    IrqSpinLock::new(()),
    IrqSpinLock::new(()),
    IrqSpinLock::new(()),
];

static INPUT_WAITQS: [WaitQueue; MAX_INPUTS] = [
    WaitQueue::new(),
    WaitQueue::new(),
    WaitQueue::new(),
    WaitQueue::new(),
];

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

/// Register a hardware `InputDevice`, exposing `/dev/input/eventN` and
/// `/sys/class/input/eventN/{name,capabilities}`. Returns `None` if all slots are occupied.
pub fn register_input(dev: Arc<dyn InputDevice>) -> Option<usize> {
    let idx = {
        let mut slots = INPUTS.lock();
        let slot = slots.iter().position(|s| s.is_none())?;
        slots[slot] = Some(dev.clone());
        slot
    };

    let rel_path = format!("input/event{}", idx);
    // Linux input char devices: major 13, minor 64+N, mode 0660 root:input.
    devtmpfs::register_char(&rel_path, 13, 64 + idx as u32, 0o660, OPEN_FNS[idx]);

    let name_str = format!("{}\n", dev.name());
    sysfs::register_node(
        &format!("class/input/event{}/name", idx),
        Box::new(move || name_str.clone()),
    );

    let cap_str = match dev.kind() {
        InputKind::Keyboard => "ev=120013 (SYN,KEY)\n",
        InputKind::Pointer => "ev=17 (SYN,KEY,REL)\n",
        InputKind::Tablet => "ev=1b (SYN,KEY,ABS)\n",
        InputKind::Generic => "ev=3 (SYN,KEY)\n",
    };
    let cap_owned = alloc::string::String::from(cap_str);
    sysfs::register_node(
        &format!("class/input/event{}/capabilities", idx),
        Box::new(move || cap_owned.clone()),
    );

    Some(idx)
}

/// Wake any tasks blocked in `read()` / `ppoll()` on `/dev/input/event{idx}`.
pub fn notify_input_ready(idx: usize) {
    if idx < MAX_INPUTS {
        INPUT_WAITQS[idx].wake_all();
    }
}

/// Crash-safe cleanup called from `sched::exit_current(pid)` so a crashed compositor
/// holding a shared `EvdevFile` fd (e.g. inherited across `fork()`) never leaves
/// `EVIOCGRAB` permanently stuck.
pub fn on_task_exit(pid: u32) {
    if pid == 0 {
        return;
    }
    for idx in 0..MAX_INPUTS {
        if GRAB_OWNER_PIDS[idx].load(Ordering::Acquire) != pid {
            continue;
        }
        let woke = {
            let _g = GRAB_POP_LOCKS[idx].lock();
            if GRAB_OWNER_PIDS[idx].load(Ordering::Acquire) == pid {
                GRAB_HOLDERS[idx].store(0, Ordering::Release);
                GRAB_OWNER_PIDS[idx].store(0, Ordering::Release);
                true
            } else {
                false
            }
        };
        if woke {
            INPUT_WAITQS[idx].wake_all();
        }
    }
}

struct EvdevFile {
    idx: usize,
    handle_id: u64,
    dev: Arc<dyn InputDevice>,
}

impl EvdevFile {
    #[inline]
    fn can_receive(&self) -> bool {
        let holder = GRAB_HOLDERS[self.idx].load(Ordering::Acquire);
        holder == 0 || holder == self.handle_id
    }
}

impl Drop for EvdevFile {
    fn drop(&mut self) {
        // Release EVIOCGRAB only when the last Arc reference to this OpenFile drops
        // (surviving dup()/fork() closes cleanly while remaining crash-safe on process exit).
        let woke = {
            let _g = GRAB_POP_LOCKS[self.idx].lock();
            if GRAB_HOLDERS[self.idx]
                .compare_exchange(self.handle_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                GRAB_OWNER_PIDS[self.idx].store(0, Ordering::Release);
                true
            } else {
                false
            }
        };
        if woke {
            INPUT_WAITQS[self.idx].wake_all();
        }
    }
}

impl FileOps for EvdevFile {
    fn read(&self, _offset: usize, buf: &mut [u8], flags: u32) -> KResult<usize> {
        let ev_size = core::mem::size_of::<InputEvent>();
        if buf.len() < ev_size {
            return Err(EINVAL);
        }
        let max_events = buf.len() / ev_size;
        let nonblock = (flags & O_NONBLOCK) != 0;

        loop {
            if self.can_receive() {
                let mut total = 0usize;
                let mut batch = [InputEvent::default(); 32];
                while total < max_events {
                    let want = (max_events - total).min(batch.len());
                    let popped = {
                        let _g = GRAB_POP_LOCKS[self.idx].lock();
                        if !self.can_receive() {
                            0
                        } else {
                            self.dev.pop_events(&mut batch[..want])
                        }
                    };
                    if popped == 0 {
                        break;
                    }
                    for ev in &batch[..popped] {
                        let bytes = unsafe {
                            core::slice::from_raw_parts(
                                (ev as *const InputEvent) as *const u8,
                                ev_size,
                            )
                        };
                        let start = total * ev_size;
                        buf[start..start + ev_size].copy_from_slice(bytes);
                        total += 1;
                    }
                    // Privacy invariant: volatile-scrub stack batch buffer.
                    zero_volatile(batch.as_mut_ptr() as *mut u8, popped * ev_size);
                    if popped < want {
                        break;
                    }
                }
                if total > 0 {
                    return Ok(total * ev_size);
                }
            }

            if nonblock {
                return Err(EAGAIN);
            }
            if has_deliverable_signal() {
                return Err(EINTR);
            }

            let mut ready = false;
            INPUT_WAITQS[self.idx].wait_until(|| {
                ready = self.can_receive() && self.dev.has_events();
                ready
            });
            if !ready && has_deliverable_signal() {
                return Err(EINTR);
            }
        }
    }

    fn ioctl(&self, req: u64, arg: u64, caller_pid: u32) -> KResult<u64> {
        if req == EVIOCGVERSION {
            user_write_val(arg, &EV_VERSION)?;
            return Ok(0);
        }
        if req == EVIOCGID {
            let id = LinuxInputId {
                bustype: 0x06, // BUS_VIRTUAL
                vendor: 0x1af4,
                product: match self.dev.kind() {
                    InputKind::Keyboard => 0x0001,
                    InputKind::Pointer => 0x0002,
                    InputKind::Tablet => 0x0003,
                    InputKind::Generic => 0x0000,
                },
                version: 0x0001,
            };
            user_write_val(arg, &id)?;
            return Ok(0);
        }
        if req == EVIOCGRAB {
            if arg != 0 {
                let _g = GRAB_POP_LOCKS[self.idx].lock();
                match GRAB_HOLDERS[self.idx].compare_exchange(
                    0,
                    self.handle_id,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        GRAB_OWNER_PIDS[self.idx].store(caller_pid, Ordering::Release);
                        return Ok(0);
                    }
                    Err(cur) if cur == self.handle_id => {
                        GRAB_OWNER_PIDS[self.idx].store(caller_pid, Ordering::Release);
                        return Ok(0);
                    }
                    Err(_) => return Err(EBUSY),
                }
            } else {
                let woke = {
                    let _g = GRAB_POP_LOCKS[self.idx].lock();
                    if GRAB_HOLDERS[self.idx]
                        .compare_exchange(self.handle_id, 0, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        GRAB_OWNER_PIDS[self.idx].store(0, Ordering::Release);
                        true
                    } else {
                        false
                    }
                };
                if woke {
                    INPUT_WAITQS[self.idx].wake_all();
                }
                return Ok(0);
            }
        }

        // Decode variable-size `_IOC(_IOC_READ, 'E', nr, len)` ioctls.
        let dir = (req >> 30) & 0x3;
        let size = ((req >> 16) & 0x3fff) as usize;
        let ioc_type = ((req >> 8) & 0xff) as u8;
        let nr = (req & 0xff) as u8;

        if dir == 2 && ioc_type == b'E' {
            // EVIOCGNAME(len) -> nr == 0x06
            if nr == 0x06 {
                if size == 0 {
                    return Err(EINVAL);
                }
                let raw = self.dev.name().as_bytes();
                let copy_len = raw.len().min(size - 1);
                let mut tmp = [0u8; 64];
                let n = copy_len.min(tmp.len() - 1);
                tmp[..n].copy_from_slice(&raw[..n]);
                tmp[n] = 0;
                user_write(arg, &tmp[..n + 1])?;
                return Ok((n + 1) as u64);
            }

            // EVIOCGBIT(ev, len) -> nr in 0x20..0x40
            if (0x20..0x40).contains(&nr) {
                let ev_type = nr - 0x20;
                let mut bits = [0u8; 8];
                if ev_type == 0 {
                    // Supported EV_* bitmask
                    bits[0] = match self.dev.kind() {
                        InputKind::Keyboard => (1 << 0) | (1 << 1), // EV_SYN | EV_KEY
                        InputKind::Pointer => (1 << 0) | (1 << 1) | (1 << 2), // SYN|KEY|REL
                        InputKind::Tablet => (1 << 0) | (1 << 1) | (1 << 3), // SYN|KEY|ABS
                        InputKind::Generic => (1 << 0) | (1 << 1),
                    };
                } else if ev_type == 1 {
                    // Basic key capabilities
                    bits[0] = 0xff;
                    bits[1] = 0xff;
                }
                let n = size.min(bits.len());
                user_write(arg, &bits[..n])?;
                return Ok(n as u64);
            }
        }

        Err(ENOTTY)
    }

    fn poll_events(&self) -> u16 {
        if self.can_receive() && self.dev.has_events() {
            POLLIN
        } else {
            0
        }
    }

    fn stat(&self) -> KResult<Stat> {
        Ok(Stat {
            mode: S_IFCHR | 0o660,
            nlink: 1,
            rdev: makedev(13, 64 + self.idx as u32),
            blksize: 4096,
            ..Stat::default()
        })
    }

    fn is_device(&self) -> bool {
        true
    }

    fn is_stream(&self) -> bool {
        true
    }
}

fn open_evdev_idx(idx: usize) -> KResult<Arc<dyn FileOps>> {
    let dev = INPUTS.lock()[idx].clone().ok_or(ENODEV)?;
    let handle_id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed);
    Ok(Arc::new(EvdevFile {
        idx,
        handle_id,
        dev,
    }))
}

fn open_ev0(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_evdev_idx(0)
}
fn open_ev1(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_evdev_idx(1)
}
fn open_ev2(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_evdev_idx(2)
}
fn open_ev3(_flags: u32) -> KResult<Arc<dyn FileOps>> {
    open_evdev_idx(3)
}

const OPEN_FNS: [fn(u32) -> KResult<Arc<dyn FileOps>>; MAX_INPUTS] =
    [open_ev0, open_ev1, open_ev2, open_ev3];
