//! Process management: Task/PCB, preemptive round-robin scheduler, ELF64 static/PIE loader, signals.

pub mod elf;
pub mod sched;
pub mod signal;
pub mod task;
