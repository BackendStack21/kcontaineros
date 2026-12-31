//! Layer 2: Minimal Kernel VT / Framebuffer Console (`drivers/vt.rs`).
//!
//! - Embedded 8x8 ASCII bitmap font (768 bytes in `.rodata`, zero deps).
//! - Clean 16-color ANSI SGR & cursor escape parser mirroring `/dev/console`
//!   onto `/dev/fb0` (Alpine dark-slate palette).
//! - Clean `KD_TEXT` (0) / `KD_GRAPHICS` (1) handoff so userspace UI apps and
//!   future Wayland-like compositors take exclusive ownership of `/dev/fb0`
//!   without kernel text overwriting them.
//! - Crash-safe restore: if the `KD_GRAPHICS` owner exits or closes the TTY/fb,
//!   the kernel volatile-scrubs the framebuffer and restores `KD_TEXT` cleanly.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{compiler_fence, AtomicU64, Ordering};
use crate::console::register_vt_mirror;
use crate::drivers::traits::{DisplayDevice, DisplayInfo, Rect};
use crate::errno::{KResult, EBUSY, EINVAL, EPERM};
use crate::sync::{zero_volatile, IrqSpinLock};

pub const KD_TEXT: u32 = 0x00;
pub const KD_GRAPHICS: u32 = 0x01;

const GLYPH_W: u32 = 8;
const GLYPH_H: u32 = 8;
const CELL_H: u32 = 10; // 8px glyph + 2px line spacing for crisp readability
const MAX_COLS: usize = 128;
const MAX_ROWS: usize = 96;

// Alpine-inspired dark slate palette (XRGB8888).
const DEFAULT_BG: u32 = 0x000F_172A; // Slate-900
const DEFAULT_FG: u32 = 0x00E2_E8F0; // Slate-200

const COLOR_DEFAULT_FG: u8 = 16;
const COLOR_DEFAULT_BG: u8 = 17;

const ANSI_PALETTE: [u32; 16] = [
    0x000F_172A, // 0: Black (Slate-900)
    0x00EF_4444, // 1: Red
    0x0010_B981, // 2: Green (Emerald)
    0x00F5_9E0B, // 3: Yellow (Amber)
    0x003B_82F6, // 4: Blue
    0x00A8_55F7, // 5: Magenta
    0x0006_B6D4, // 6: Cyan
    0x00CB_D5E1, // 7: White (Slate-300)
    0x0047_5569, // 8: Bright Black (Slate-600)
    0x00F8_7171, // 9: Bright Red
    0x0034_D399, // 10: Bright Green
    0x00FB_BF24, // 11: Bright Yellow
    0x0060_A5FA, // 12: Bright Blue
    0x00C0_84FC, // 13: Bright Magenta
    0x0022_D3EE, // 14: Bright Cyan
    0x00F8_FAFC, // 15: Bright White
];

#[inline]
const fn color_u32(id: u8) -> u32 {
    if (id as usize) < ANSI_PALETTE.len() {
        ANSI_PALETTE[id as usize]
    } else if id == COLOR_DEFAULT_FG {
        DEFAULT_FG
    } else {
        DEFAULT_BG
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct Cell {
    ch: u8,
    fg: u8,
    bg: u8,
}

impl Cell {
    #[inline]
    const fn blank(bg: u8) -> Self {
        Self {
            ch: b' ',
            fg: COLOR_DEFAULT_FG,
            bg,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum AnsiState {
    Normal,
    Esc,
    Csi,
}

#[derive(Copy, Clone)]
struct DirtyBox {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
}

#[inline]
unsafe fn fb_pixels_mut(info: &DisplayInfo) -> &'static mut [u32] {
    core::slice::from_raw_parts_mut(info.fb_virt as *mut u32, info.fb_size / 4)
}

/// Single-pass volatile fill of the framebuffer with `val` (cannot be elided by the compiler).
#[inline(never)]
fn volatile_fill_fb(info: &DisplayInfo, val: u32) {
    let words = info.fb_size / 4;
    let ptr = info.fb_virt as *mut u32;
    for i in 0..words {
        unsafe { ptr.add(i).write_volatile(val) };
    }
    let rem = info.fb_size % 4;
    if rem != 0 {
        zero_volatile((info.fb_virt as usize + words * 4) as *mut u8, rem);
    }
    compiler_fence(Ordering::SeqCst);
}

fn fill_fb_color(info: &DisplayInfo, color: u32) {
    let stride_px = (info.stride / 4) as usize;
    let width = info.width as usize;
    let height = info.height as usize;
    let fb = unsafe { fb_pixels_mut(info) };
    if stride_px == width && height.saturating_mul(width) <= fb.len() {
        fb[..height * width].fill(color);
    } else {
        for y in 0..height {
            let start = y * stride_px;
            let end = start.saturating_add(width);
            if end <= fb.len() {
                fb[start..end].fill(color);
            }
        }
    }
}

fn draw_glyph_fb(info: &DisplayInfo, col: u32, row: u32, cell: Cell) {
    let px_x = col * GLYPH_W;
    let px_y = row * CELL_H;
    if px_x + GLYPH_W > info.width || px_y + CELL_H > info.height {
        return;
    }

    let glyph = glyph_for(cell.ch);
    let stride_px = (info.stride / 4) as usize;
    let fb = unsafe { fb_pixels_mut(info) };
    let fg = color_u32(cell.fg);
    let bg = color_u32(cell.bg);

    for gy in 0..CELL_H {
        let bits = if gy < GLYPH_H { glyph[gy as usize] } else { 0 };
        let row_off = (px_y + gy) as usize * stride_px + px_x as usize;
        if row_off.saturating_add(GLYPH_W as usize) > fb.len() {
            break;
        }
        let dst = &mut fb[row_off..row_off + GLYPH_W as usize];
        if bits == 0 {
            dst.fill(bg);
        } else {
            for gx in 0..GLYPH_W as usize {
                dst[gx] = if (bits & (1u8 << gx)) != 0 { fg } else { bg };
            }
        }
    }
}

struct VtState {
    display: Option<Arc<dyn DisplayDevice>>,
    info: Option<DisplayInfo>,
    mode: u32,
    scrubbing: bool,
    graphics_owner_pid: Option<u32>,
    graphics_owner_handle: Option<u64>,
    cols: u32,
    rows: u32,
    col: u32,
    row: u32,
    fg_id: u8,
    bg_id: u8,
    bold: bool,
    ansi: AnsiState,
    params: [u32; 4],
    param_idx: usize,
    param_has_digit: bool,
    /// Compact character-cell grid (`cols * rows`) for coalescing scrolls & clears.
    /// Stored as `Option<Box<[Cell]>>` so `VtState::new()` is all-zero bytes and lives in `.bss`.
    grid: Option<Box<[Cell]>>,
    top_row: usize,
    row_dirty_min: [u16; MAX_ROWS],
    row_dirty_max: [u16; MAX_ROWS],
    batch_cleared: bool,
    batch_clear_bg: u8,
    batch_scrolls: u32,
    any_written_since_clear: bool,
}

impl VtState {
    const fn new() -> Self {
        Self {
            display: None,
            info: None,
            mode: KD_TEXT,
            scrubbing: false,
            graphics_owner_pid: None,
            graphics_owner_handle: None,
            cols: 0,
            rows: 0,
            col: 0,
            row: 0,
            fg_id: 0,
            bg_id: 0,
            bold: false,
            ansi: AnsiState::Normal,
            params: [0; 4],
            param_idx: 0,
            param_has_digit: false,
            grid: None,
            top_row: 0,
            row_dirty_min: [0; MAX_ROWS],
            row_dirty_max: [0; MAX_ROWS],
            batch_cleared: false,
            batch_clear_bg: 0,
            batch_scrolls: 0,
            any_written_since_clear: false,
        }
    }

    fn reset_dirty_tracking(&mut self) {
        let rows = (self.rows as usize).min(MAX_ROWS);
        self.row_dirty_min[..rows].fill(u16::MAX);
        self.row_dirty_max[..rows].fill(0);
        self.batch_cleared = false;
        self.batch_scrolls = 0;
        self.any_written_since_clear = false;
    }

    fn reset_grid_default(&mut self) {
        self.col = 0;
        self.row = 0;
        self.fg_id = COLOR_DEFAULT_FG;
        self.bg_id = COLOR_DEFAULT_BG;
        self.bold = false;
        self.ansi = AnsiState::Normal;
        self.top_row = 0;
        if let Some(ref mut grid) = self.grid {
            grid.fill(Cell::blank(COLOR_DEFAULT_BG));
        }
        self.reset_dirty_tracking();
    }

    fn clear_grid(&mut self) {
        self.col = 0;
        self.row = 0;
        if self.batch_cleared && self.batch_clear_bg == self.bg_id && !self.any_written_since_clear {
            return;
        }
        if let Some(ref mut grid) = self.grid {
            grid.fill(Cell::blank(self.bg_id));
        }
        self.top_row = 0;
        let rows = (self.rows as usize).min(MAX_ROWS);
        self.row_dirty_min[..rows].fill(u16::MAX);
        self.row_dirty_max[..rows].fill(0);
        self.batch_cleared = true;
        self.batch_clear_bg = self.bg_id;
        self.batch_scrolls = 0;
        self.any_written_since_clear = false;
    }

    fn scroll_grid_one(&mut self) {
        let rows = self.rows as usize;
        let cols = self.cols as usize;
        let Some(ref mut grid) = self.grid else {
            return;
        };
        if rows == 0 || cols == 0 || grid.len() < rows * cols {
            return;
        }
        self.top_row = (self.top_row + 1) % rows;
        let bottom_phys = (self.top_row + rows - 1) % rows;
        let row_start = bottom_phys * cols;
        grid[row_start..row_start + cols].fill(Cell::blank(self.bg_id));
        self.row_dirty_min[bottom_phys] = u16::MAX;
        self.row_dirty_max[bottom_phys] = 0;

        if !self.batch_cleared {
            self.batch_scrolls = self.batch_scrolls.saturating_add(1);
            if self.batch_scrolls >= self.rows {
                self.batch_cleared = true;
                self.batch_clear_bg = self.bg_id;
                self.batch_scrolls = 0;
                self.any_written_since_clear = false;
            }
        }
    }

    #[inline]
    fn set_cell(&mut self, col: u32, row: u32, ch: u8) {
        let rows = self.rows as usize;
        let cols = self.cols as usize;
        let Some(ref mut grid) = self.grid else {
            return;
        };
        if (col as usize) >= cols || (row as usize) >= rows || grid.len() < rows * cols {
            return;
        }
        let phys = (self.top_row + row as usize) % rows;
        let idx = phys * cols + col as usize;
        grid[idx] = Cell {
            ch,
            fg: self.fg_id,
            bg: self.bg_id,
        };
        self.any_written_since_clear = true;
        let c16 = col as u16;
        if c16 < self.row_dirty_min[phys] {
            self.row_dirty_min[phys] = c16;
        }
        if c16 + 1 > self.row_dirty_max[phys] {
            self.row_dirty_max[phys] = c16 + 1;
        }
    }

    /// Commit all coalesced cell updates, scrolls, and clears from the current batch
    /// to the framebuffer in at most one screenful of pixel writes.
    fn commit_fb(&mut self) -> Option<Rect> {
        let info = self.info?;
        let rows = self.rows as usize;
        let cols = self.cols as usize;
        let grid = self.grid.as_deref()?;
        if rows == 0 || cols == 0 || grid.len() < rows * cols {
            return None;
        }

        if self.batch_cleared {
            let clear_bg_id = self.batch_clear_bg;
            fill_fb_color(&info, color_u32(clear_bg_id));
            for r in 0..rows {
                let phys = (self.top_row + r) % rows;
                let row_slice = &grid[phys * cols..(phys + 1) * cols];
                for (c, &cell) in row_slice.iter().enumerate() {
                    if cell.ch != b' ' || cell.bg != clear_bg_id {
                        draw_glyph_fb(&info, c as u32, r as u32, cell);
                    }
                }
            }
            self.reset_dirty_tracking();
            return Some(Rect {
                x: 0,
                y: 0,
                w: info.width,
                h: info.height,
            });
        }

        if self.batch_scrolls > 0 {
            let scroll = (self.batch_scrolls as usize).min(rows);
            let stride_px = (info.stride / 4) as usize;
            let row_px = stride_px * CELL_H as usize;
            let scroll_px = scroll * row_px;
            let visible_px = rows * row_px;
            let fb = unsafe { fb_pixels_mut(&info) };
            let bg_color = color_u32(self.bg_id);

            if visible_px > scroll_px && visible_px <= fb.len() {
                fb.copy_within(scroll_px..visible_px, 0);
                let start_y = (rows - scroll) * CELL_H as usize;
                let end_y = info.height as usize;
                let width = info.width as usize;
                if stride_px == width && end_y.saturating_mul(width) <= fb.len() {
                    fb[start_y * width..end_y * width].fill(bg_color);
                } else {
                    for y in start_y..end_y {
                        let start = y * stride_px;
                        let end = start.saturating_add(width);
                        if end <= fb.len() {
                            fb[start..end].fill(bg_color);
                        }
                    }
                }
                for r in 0..rows {
                    let phys = (self.top_row + r) % rows;
                    if r >= rows - scroll {
                        let row_slice = &grid[phys * cols..(phys + 1) * cols];
                        for (c, &cell) in row_slice.iter().enumerate() {
                            if cell.ch != b' ' || cell.bg != self.bg_id {
                                draw_glyph_fb(&info, c as u32, r as u32, cell);
                            }
                        }
                    } else {
                        let x0 = self.row_dirty_min[phys] as usize;
                        let x1 = (self.row_dirty_max[phys] as usize).min(cols);
                        if x0 < x1 {
                            let row_slice = &grid[phys * cols..(phys + 1) * cols];
                            for c in x0..x1 {
                                draw_glyph_fb(&info, c as u32, r as u32, row_slice[c]);
                            }
                        }
                    }
                }
            } else {
                fill_fb_color(&info, bg_color);
                for r in 0..rows {
                    let phys = (self.top_row + r) % rows;
                    let row_slice = &grid[phys * cols..(phys + 1) * cols];
                    for (c, &cell) in row_slice.iter().enumerate() {
                        if cell.ch != b' ' || cell.bg != self.bg_id {
                            draw_glyph_fb(&info, c as u32, r as u32, cell);
                        }
                    }
                }
            }
            self.reset_dirty_tracking();
            return Some(Rect {
                x: 0,
                y: 0,
                w: info.width,
                h: info.height,
            });
        }

        let mut dirty: Option<DirtyBox> = None;
        for r in 0..rows {
            let phys = (self.top_row + r) % rows;
            let x0 = self.row_dirty_min[phys] as usize;
            let x1 = (self.row_dirty_max[phys] as usize).min(cols);
            if x0 < x1 {
                let row_slice = &grid[phys * cols..(phys + 1) * cols];
                for c in x0..x1 {
                    draw_glyph_fb(&info, c as u32, r as u32, row_slice[c]);
                }
                let px_x0 = (x0 as u32) * GLYPH_W;
                let px_y0 = (r as u32) * CELL_H;
                let px_x1 = (x1 as u32) * GLYPH_W;
                let px_y1 = px_y0 + CELL_H;
                dirty = Some(match dirty {
                    None => DirtyBox {
                        x0: px_x0,
                        y0: px_y0,
                        x1: px_x1,
                        y1: px_y1,
                    },
                    Some(d) => DirtyBox {
                        x0: d.x0.min(px_x0),
                        y0: d.y0.min(px_y0),
                        x1: d.x1.max(px_x1),
                        y1: d.y1.max(px_y1),
                    },
                });
                self.row_dirty_min[phys] = u16::MAX;
                self.row_dirty_max[phys] = 0;
            }
        }

        let d = dirty?;
        let x0 = d.x0.min(info.width);
        let y0 = d.y0.min(info.height);
        let x1 = d.x1.min(info.width);
        let y1 = d.y1.min(info.height);
        if x1 > x0 && y1 > y0 {
            Some(Rect {
                x: x0,
                y: y0,
                w: x1 - x0,
                h: y1 - y0,
            })
        } else {
            None
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        if self.row + 1 >= self.rows {
            self.scroll_grid_one();
        } else {
            self.row += 1;
        }
    }

    fn put_char(&mut self, b: u8) {
        match self.ansi {
            AnsiState::Normal => match b {
                0x1b => {
                    self.ansi = AnsiState::Esc;
                }
                b'\n' => self.newline(),
                b'\r' => self.col = 0,
                b'\t' => {
                    let next = (self.col + 8) & !7;
                    if next >= self.cols {
                        self.newline();
                    } else {
                        while self.col < next {
                            self.set_cell(self.col, self.row, b' ');
                            self.col += 1;
                        }
                    }
                }
                0x08 => {
                    if self.col > 0 {
                        self.col -= 1;
                        self.set_cell(self.col, self.row, b' ');
                    }
                }
                0x20..=0x7e => {
                    self.set_cell(self.col, self.row, b);
                    self.col += 1;
                    if self.col >= self.cols {
                        self.newline();
                    }
                }
                _ => {}
            },
            AnsiState::Esc => {
                if b == b'[' {
                    self.ansi = AnsiState::Csi;
                    self.params = [0; 4];
                    self.param_idx = 0;
                    self.param_has_digit = false;
                } else {
                    self.ansi = AnsiState::Normal;
                }
            }
            AnsiState::Csi => match b {
                b'0'..=b'9' => {
                    if self.param_idx < self.params.len() {
                        self.params[self.param_idx] = self.params[self.param_idx]
                            .saturating_mul(10)
                            .saturating_add((b - b'0') as u32);
                        self.param_has_digit = true;
                    }
                }
                b';' => {
                    if self.param_idx + 1 < self.params.len() {
                        self.param_idx += 1;
                        self.param_has_digit = false;
                    }
                }
                b'm' => {
                    self.apply_sgr();
                    self.ansi = AnsiState::Normal;
                }
                b'J' => {
                    if self.params[0] == 2 {
                        self.clear_grid();
                    }
                    self.ansi = AnsiState::Normal;
                }
                b'H' | b'f' => {
                    let r = self.params[0].saturating_sub(1).min(self.rows.saturating_sub(1));
                    let c = self.params[1].saturating_sub(1).min(self.cols.saturating_sub(1));
                    self.row = r;
                    self.col = c;
                    self.ansi = AnsiState::Normal;
                }
                b'K' => {
                    for c in self.col..self.cols {
                        self.set_cell(c, self.row, b' ');
                    }
                    self.ansi = AnsiState::Normal;
                }
                0x40..=0x7e => {
                    self.ansi = AnsiState::Normal;
                }
                _ => {
                    self.ansi = AnsiState::Normal;
                }
            },
        }
    }

    fn apply_sgr(&mut self) {
        let count = if self.param_idx == 0 && !self.param_has_digit {
            self.params[0] = 0;
            1
        } else {
            self.param_idx + 1
        };

        for i in 0..count {
            match self.params[i] {
                0 => {
                    self.fg_id = COLOR_DEFAULT_FG;
                    self.bg_id = COLOR_DEFAULT_BG;
                    self.bold = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                30..=37 => {
                    self.fg_id = (self.params[i] - 30) as u8 + if self.bold { 8 } else { 0 };
                }
                39 => self.fg_id = COLOR_DEFAULT_FG,
                40..=47 => {
                    self.bg_id = (self.params[i] - 40) as u8;
                }
                49 => self.bg_id = COLOR_DEFAULT_BG,
                90..=97 => {
                    self.fg_id = (self.params[i] - 90 + 8) as u8;
                }
                100..=107 => {
                    self.bg_id = (self.params[i] - 100 + 8) as u8;
                }
                _ => {}
            }
        }
    }
}

static VT: IrqSpinLock<VtState> = IrqSpinLock::new(VtState::new());
/// Monotonic counter incremented each time VT completes a `KD_GRAPHICS -> KD_TEXT` scrub+flush.
static SCRUB_EPOCH: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn scrub_epoch() -> u64 {
    SCRUB_EPOCH.load(Ordering::Acquire)
}

/// Attach the primary display (`/dev/fb0`) to the kernel VT console and enable
/// `console::register_vt_mirror` so kernel & `/dev/console` text appears on screen.
pub fn attach_display(dev: Arc<dyn DisplayDevice>) {
    let info = dev.info();
    let cols = (info.width / GLYPH_W).clamp(1, MAX_COLS as u32);
    let rows = (info.height / CELL_H).clamp(1, MAX_ROWS as u32);
    let grid = vec![Cell::blank(COLOR_DEFAULT_BG); (cols as usize) * (rows as usize)];

    fill_fb_color(&info, DEFAULT_BG);
    {
        let mut vt = VT.lock();
        vt.display = Some(dev.clone());
        vt.info = Some(info);
        vt.cols = cols;
        vt.rows = rows;
        vt.grid = Some(grid.into_boxed_slice());
        vt.reset_grid_default();
    }
    let _ = dev.flush(None);
    register_vt_mirror(write_bytes);
}

/// Mirror bytes to the framebuffer VT if attached and currently in `KD_TEXT` mode.
pub fn write_bytes(bytes: &[u8]) {
    let (disp, dirty_rect) = {
        let mut vt = VT.lock();
        if vt.mode != KD_TEXT || vt.scrubbing || vt.display.is_none() {
            return;
        }
        for &b in bytes {
            vt.put_char(b);
        }
        let rect = vt.commit_fb();
        if rect.is_none() {
            return;
        }
        (vt.display.clone(), rect)
    };
    if let (Some(d), Some(rect)) = (disp, dirty_rect) {
        let _ = d.flush(Some(rect));
    }
}

/// Return VT `(rows, cols)` for `TIOCGWINSZ`.
pub fn dimensions() -> (u16, u16) {
    let vt = VT.lock();
    if vt.rows == 0 || vt.cols == 0 {
        (24, 80)
    } else {
        (vt.rows as u16, vt.cols as u16)
    }
}

/// Return the PID currently owning `KD_GRAPHICS` (if active or mid-scrub).
pub fn graphics_owner_pid() -> Option<u32> {
    let vt = VT.lock();
    if vt.mode == KD_GRAPHICS || vt.scrubbing {
        vt.graphics_owner_pid
    } else {
        None
    }
}

/// Gate `/dev/fb0` I/O, `mmap_phys`, and `FBIOPAN_DISPLAY` against active `KD_GRAPHICS`
/// ownership by another PID or an in-progress framebuffer scrub.
pub fn check_fb_access(caller_pid: u32) -> KResult<()> {
    let vt = VT.lock();
    if vt.scrubbing {
        return Err(EBUSY);
    }
    if vt.mode == KD_GRAPHICS {
        if let Some(owner) = vt.graphics_owner_pid {
            if owner != caller_pid {
                return Err(EBUSY);
            }
        }
    }
    Ok(())
}

fn set_mode_inner(
    mode: u32,
    caller_pid: u32,
    caller_has_cap_tty_config: bool,
    handle_id: Option<u64>,
) -> KResult<()> {
    if mode != KD_TEXT && mode != KD_GRAPHICS {
        return Err(EINVAL);
    }
    let (entered_graphics, exited_graphics, restore_disp, restore_info) = {
        let mut vt = VT.lock();
        if vt.scrubbing {
            return Err(EBUSY);
        }
        if mode == KD_GRAPHICS {
            if !caller_has_cap_tty_config {
                return Err(EPERM);
            }
            if let Some(owner) = vt.graphics_owner_pid {
                if owner != caller_pid {
                    return Err(EBUSY);
                }
            }
            vt.mode = KD_GRAPHICS;
            vt.graphics_owner_pid = Some(caller_pid);
            if handle_id.is_some() {
                vt.graphics_owner_handle = handle_id;
            }
            (true, false, None, None)
        } else {
            if vt.graphics_owner_pid != Some(caller_pid) && !caller_has_cap_tty_config {
                return Err(EPERM);
            }
            if vt.mode == KD_GRAPHICS {
                if let (Some(disp), Some(info)) = (vt.display.clone(), vt.info) {
                    // Hold `scrubbing = true` while keeping `mode == KD_GRAPHICS` and
                    // `graphics_owner_pid` set until the single-pass volatile scrub finishes.
                    vt.scrubbing = true;
                    (false, true, Some(disp), Some(info))
                } else {
                    vt.mode = KD_TEXT;
                    vt.graphics_owner_pid = None;
                    vt.graphics_owner_handle = None;
                    (false, true, None, None)
                }
            } else {
                (false, false, None, None)
            }
        }
    };

    // [R9-SEC-3]: Revoke stale /dev/fb0 device mmap VMAs strictly outside VT.lock().
    if entered_graphics {
        crate::proc::sched::revoke_other_device_mappings(Some(caller_pid));
    } else if exited_graphics {
        // Revoke BEFORE scrubbing the framebuffer so exiting compositors / forked children
        // cannot observe post-exit KD_TEXT console output via stale /dev/fb0 PTEs.
        crate::proc::sched::revoke_other_device_mappings(None);
    }

    // Privacy invariant & [R8-PERF-2]: single-pass volatile fill with DEFAULT_BG outside VT.lock()
    // scrubs all userspace pixels and prepares a clean KD_TEXT screen without a 2nd full-FB clear.
    if let (Some(disp), Some(info)) = (restore_disp, restore_info) {
        volatile_fill_fb(&info, DEFAULT_BG);
        {
            let mut vt = VT.lock();
            vt.reset_grid_default();
            vt.mode = KD_TEXT;
            vt.graphics_owner_pid = None;
            vt.graphics_owner_handle = None;
            vt.scrubbing = false;
            SCRUB_EPOCH.fetch_add(1, Ordering::Release);
        }
        let _ = disp.flush(Some(Rect {
            x: 0,
            y: 0,
            w: info.width,
            h: info.height,
        }));
    }
    Ok(())
}

/// Switch VT between `KD_TEXT` (0) and `KD_GRAPHICS` (1), binding `KD_GRAPHICS` to `handle_id`.
pub fn set_mode_for_handle(mode: u32, caller_pid: u32, handle_id: Option<u64>) -> KResult<()> {
    let caller_has_cap = crate::proc::sched::find_task(caller_pid)
        .map(|t| t.lock().sec.has_cap(crate::sec::cap::CAP_SYS_TTY_CONFIG))
        .unwrap_or(false);
    set_mode_inner(mode, caller_pid, caller_has_cap, handle_id)
}

/// Switch VT between `KD_TEXT` (0) and `KD_GRAPHICS` (1).
pub fn set_mode(mode: u32, caller_pid: u32) -> KResult<()> {
    set_mode_for_handle(mode, caller_pid, None)
}

pub fn get_mode() -> u32 {
    VT.lock().mode
}

/// Crash-safe cleanup called directly from `sched::exit_current(pid)` so even when
/// the owning TTY `OpenFile` is shared across `fork()` (e.g. PID 1's `/dev/console`),
/// exiting the `KD_GRAPHICS` owner revokes `/dev/fb0` mappings, volatile-scrubs the
/// framebuffer, and restores `KD_TEXT`.
pub fn on_task_exit(pid: u32) {
    let should_restore = {
        let vt = VT.lock();
        vt.mode == KD_GRAPHICS && !vt.scrubbing && vt.graphics_owner_pid == Some(pid)
    };
    if should_restore {
        let _ = set_mode_inner(KD_TEXT, pid, false, None);
    }
}

/// Crash-safe cleanup called from `Drop` on the owning TTY handle (`ConsoleFile`),
/// so closing a `dup()`'d fd does not prematurely tear down `KD_GRAPHICS`.
pub fn on_handle_drop(handle_id: u64) {
    let owner = {
        let vt = VT.lock();
        if vt.mode == KD_GRAPHICS && !vt.scrubbing && vt.graphics_owner_handle == Some(handle_id) {
            vt.graphics_owner_pid
        } else {
            None
        }
    };
    if let Some(pid) = owner {
        let _ = set_mode_inner(KD_TEXT, pid, false, None);
    }
}

/// Legacy compatibility hook: restores `KD_TEXT` only if `KD_GRAPHICS` was acquired
/// without a handle ID (`graphics_owner_handle == None`).
pub fn on_fd_release(owner_pid: u32) {
    let should_restore = {
        let vt = VT.lock();
        vt.mode == KD_GRAPHICS
            && !vt.scrubbing
            && vt.graphics_owner_handle.is_none()
            && vt.graphics_owner_pid == Some(owner_pid)
    };
    if should_restore {
        let _ = set_mode_inner(KD_TEXT, owner_pid, false, None);
    }
}

/// Lookup 8x8 glyph bitmap for printable ASCII (`0x20..=0x7E`), `?` fallback.
#[inline]
fn glyph_for(ch: u8) -> &'static [u8; 8] {
    if (0x20..=0x7e).contains(&ch) {
        &FONT_8X8[(ch - 0x20) as usize]
    } else {
        &FONT_8X8[(b'?' - 0x20) as usize]
    }
}

/// Compact 8x8 ASCII bitmap font (95 glyphs: 0x20..=0x7E, MSB = leftmost pixel).
static FONT_8X8: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3c, 0x3c, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x36, 0x36, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x36, 0x36, 0x7f, 0x36, 0x7f, 0x36, 0x36, 0x00], // '#'
    [0x0c, 0x3e, 0x03, 0x1e, 0x30, 0x1f, 0x0c, 0x00], // '$'
    [0x00, 0x63, 0x33, 0x18, 0x0c, 0x66, 0x63, 0x00], // '%'
    [0x1c, 0x36, 0x1c, 0x6e, 0x3b, 0x33, 0x6e, 0x00], // '&'
    [0x18, 0x18, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x18, 0x0c, 0x06, 0x06, 0x06, 0x0c, 0x18, 0x00], // '('
    [0x06, 0x0c, 0x18, 0x18, 0x18, 0x0c, 0x06, 0x00], // ')'
    [0x00, 0x66, 0x3c, 0xff, 0x3c, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x18, 0x18, 0x7e, 0x18, 0x18, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x0c], // ','
    [0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
    [0x60, 0x30, 0x18, 0x0c, 0x06, 0x03, 0x01, 0x00], // '/'
    [0x3e, 0x63, 0x73, 0x7b, 0x6f, 0x67, 0x3e, 0x00], // '0'
    [0x0c, 0x0e, 0x0c, 0x0c, 0x0c, 0x0c, 0x3f, 0x00], // '1'
    [0x1e, 0x33, 0x30, 0x1c, 0x06, 0x33, 0x3f, 0x00], // '2'
    [0x1e, 0x33, 0x30, 0x1c, 0x30, 0x33, 0x1e, 0x00], // '3'
    [0x38, 0x3c, 0x36, 0x33, 0x7f, 0x30, 0x78, 0x00], // '4'
    [0x3f, 0x03, 0x1f, 0x30, 0x30, 0x33, 0x1e, 0x00], // '5'
    [0x1c, 0x06, 0x03, 0x1f, 0x33, 0x33, 0x1e, 0x00], // '6'
    [0x3f, 0x33, 0x30, 0x18, 0x0c, 0x0c, 0x0c, 0x00], // '7'
    [0x1e, 0x33, 0x33, 0x1e, 0x33, 0x33, 0x1e, 0x00], // '8'
    [0x1e, 0x33, 0x33, 0x3e, 0x30, 0x18, 0x0e, 0x00], // '9'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00], // ':'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x0c], // ';'
    [0x18, 0x0c, 0x06, 0x03, 0x06, 0x0c, 0x18, 0x00], // '<'
    [0x00, 0x00, 0x7e, 0x00, 0x00, 0x7e, 0x00, 0x00], // '='
    [0x06, 0x0c, 0x18, 0x30, 0x18, 0x0c, 0x06, 0x00], // '>'
    [0x1e, 0x33, 0x30, 0x18, 0x0c, 0x00, 0x0c, 0x00], // '?'
    [0x3e, 0x63, 0x7b, 0x7b, 0x7b, 0x03, 0x1e, 0x00], // '@'
    [0x0c, 0x1e, 0x33, 0x33, 0x3f, 0x33, 0x33, 0x00], // 'A'
    [0x3f, 0x66, 0x66, 0x3e, 0x66, 0x66, 0x3f, 0x00], // 'B'
    [0x3c, 0x66, 0x03, 0x03, 0x03, 0x66, 0x3c, 0x00], // 'C'
    [0x1f, 0x36, 0x66, 0x66, 0x66, 0x36, 0x1f, 0x00], // 'D'
    [0x7f, 0x46, 0x16, 0x1e, 0x16, 0x46, 0x7f, 0x00], // 'E'
    [0x7f, 0x46, 0x16, 0x1e, 0x16, 0x06, 0x0f, 0x00], // 'F'
    [0x3c, 0x66, 0x03, 0x03, 0x73, 0x66, 0x7c, 0x00], // 'G'
    [0x33, 0x33, 0x33, 0x3f, 0x33, 0x33, 0x33, 0x00], // 'H'
    [0x1e, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // 'I'
    [0x78, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1e, 0x00], // 'J'
    [0x67, 0x66, 0x36, 0x1e, 0x36, 0x66, 0x67, 0x00], // 'K'
    [0x0f, 0x06, 0x06, 0x06, 0x46, 0x66, 0x7f, 0x00], // 'L'
    [0x63, 0x77, 0x7f, 0x7f, 0x6b, 0x63, 0x63, 0x00], // 'M'
    [0x63, 0x67, 0x6f, 0x7b, 0x73, 0x63, 0x63, 0x00], // 'N'
    [0x1c, 0x36, 0x63, 0x63, 0x63, 0x36, 0x1c, 0x00], // 'O'
    [0x3f, 0x66, 0x66, 0x3e, 0x06, 0x06, 0x0f, 0x00], // 'P'
    [0x1e, 0x33, 0x33, 0x33, 0x3b, 0x1e, 0x38, 0x00], // 'Q'
    [0x3f, 0x66, 0x66, 0x3e, 0x36, 0x66, 0x67, 0x00], // 'R'
    [0x1e, 0x33, 0x07, 0x0e, 0x38, 0x33, 0x1e, 0x00], // 'S'
    [0x3f, 0x2d, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // 'T'
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x3f, 0x00], // 'U'
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x1e, 0x0c, 0x00], // 'V'
    [0x63, 0x63, 0x63, 0x6b, 0x7f, 0x77, 0x63, 0x00], // 'W'
    [0x63, 0x63, 0x36, 0x1c, 0x1c, 0x36, 0x63, 0x00], // 'X'
    [0x33, 0x33, 0x33, 0x1e, 0x0c, 0x0c, 0x1e, 0x00], // 'Y'
    [0x7f, 0x63, 0x31, 0x18, 0x4c, 0x66, 0x7f, 0x00], // 'Z'
    [0x1e, 0x06, 0x06, 0x06, 0x06, 0x06, 0x1e, 0x00], // '['
    [0x03, 0x06, 0x0c, 0x18, 0x30, 0x60, 0x40, 0x00], // '\\'
    [0x1e, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1e, 0x00], // ']'
    [0x08, 0x1c, 0x36, 0x63, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], // '_'
    [0x0c, 0x0c, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x1e, 0x30, 0x3e, 0x33, 0x6e, 0x00], // 'a'
    [0x07, 0x06, 0x06, 0x3e, 0x66, 0x66, 0x3b, 0x00], // 'b'
    [0x00, 0x00, 0x1e, 0x33, 0x03, 0x33, 0x1e, 0x00], // 'c'
    [0x38, 0x30, 0x30, 0x3e, 0x33, 0x33, 0x6e, 0x00], // 'd'
    [0x00, 0x00, 0x1e, 0x33, 0x3f, 0x03, 0x1e, 0x00], // 'e'
    [0x1c, 0x36, 0x06, 0x0f, 0x06, 0x06, 0x0f, 0x00], // 'f'
    [0x00, 0x00, 0x6e, 0x33, 0x33, 0x3e, 0x30, 0x1f], // 'g'
    [0x07, 0x06, 0x36, 0x6e, 0x66, 0x66, 0x67, 0x00], // 'h'
    [0x0c, 0x00, 0x0e, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // 'i'
    [0x30, 0x00, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1e], // 'j'
    [0x07, 0x06, 0x66, 0x36, 0x1e, 0x36, 0x67, 0x00], // 'k'
    [0x0e, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // 'l'
    [0x00, 0x00, 0x33, 0x7f, 0x7f, 0x6b, 0x63, 0x00], // 'm'
    [0x00, 0x00, 0x1f, 0x33, 0x33, 0x33, 0x33, 0x00], // 'n'
    [0x00, 0x00, 0x1e, 0x33, 0x33, 0x33, 0x1e, 0x00], // 'o'
    [0x00, 0x00, 0x3b, 0x66, 0x66, 0x3e, 0x06, 0x0f], // 'p'
    [0x00, 0x00, 0x6e, 0x33, 0x33, 0x3e, 0x30, 0x78], // 'q'
    [0x00, 0x00, 0x3b, 0x6e, 0x66, 0x06, 0x0f, 0x00], // 'r'
    [0x00, 0x00, 0x3e, 0x03, 0x1e, 0x30, 0x1f, 0x00], // 's'
    [0x08, 0x0c, 0x3e, 0x0c, 0x0c, 0x2c, 0x18, 0x00], // 't'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x6e, 0x00], // 'u'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x1e, 0x0c, 0x00], // 'v'
    [0x00, 0x00, 0x63, 0x6b, 0x7f, 0x7f, 0x36, 0x00], // 'w'
    [0x00, 0x00, 0x63, 0x36, 0x1c, 0x36, 0x63, 0x00], // 'x'
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x3e, 0x30, 0x1f], // 'y'
    [0x00, 0x00, 0x3f, 0x19, 0x0c, 0x26, 0x3f, 0x00], // 'z'
    [0x38, 0x0c, 0x0c, 0x07, 0x0c, 0x0c, 0x38, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x07, 0x0c, 0x0c, 0x38, 0x0c, 0x0c, 0x07, 0x00], // '}'
    [0x6e, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];
