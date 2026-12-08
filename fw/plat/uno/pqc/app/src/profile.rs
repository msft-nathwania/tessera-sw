// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.
//! Per-request metrics published in PSRAM for a CP-side reader to print.
//!
//! Each core owns `STRIDE` bytes in the PSRAM gap between the FP0 operand
//! slot (ends 0x2C80) and `reset_type` (0x3AFC): a header, per-op cycle
//! statistics and a ring of the last `RING` requests. Every ring entry
//! carries a content tag, FNV-1a-32 over the first 64 bytes of the output
//! (public key, signature, or SHAKE output; verify: the input signature),
//! which the host computes over the same bytes to join an entry to its DDI
//! request.
//!
//! Entries are published under a per-entry sequence (seqlock): the entry's
//! gseq is cleared, the fields written, then gseq set, then the header gseq.
//! A reader accepts an entry only if its gseq is the expected value both
//! before and after copying it. The header magic is written last at boot.
//!
//! The header carries an app id, so other fastpath images can publish the
//! same layout and be decoded by the same reader.

use core::ptr::addr_of;
use core::ptr::read_volatile;
use core::ptr::write_volatile;

use crate::mailbox;

const BASE: usize = 0x0001_0000 + 0x2C80;
const STRIDE: usize = 0x4D0;
const LIMIT: usize = 0x0001_0000 + 0x3AFC; // reset_type
const MAGIC: u32 = 0x584D_5046; // "FPMX"
const VERSION: u32 = 1;
const APP_RUST: u32 = 2;
const RING: usize = 24;
const NOPS: usize = 8;
const TAG_LEN: usize = 64;

/// Fill for the unused stack; the lowest word that differs is the peak.
const STACK_PAINT: u32 = 0xC5C5_C5C5;

const TCON_TIMER_LO: usize = 0xB000_5000;
const TCON_TIMER_HI: usize = 0xB000_5004;

#[repr(C)]
struct Header {
    magic: u32,
    ident: u32,
    layout: u32,
    gseq: u32,
    stack_size: u32,
    stack_peak_max: u32,
    pool_peak_max: u32,
    pool_cap: u32,
    boot_tsc_lo: u32,
    boot_tsc_hi: u32,
    boot_dwt: u32,
    flags: u32,
    sig_stage_len: u32,
    rsvd: [u32; 3],
}

#[repr(C)]
struct Stat {
    count: u32,
    min: u32,
    max: u32,
    rsvd: u32,
    sum_lo: u32,
    sum_hi: u32,
}

#[repr(C)]
struct Entry {
    gseq: u32,
    tag: u32,
    info: u32,
    req_seq: u32,
    cycles: u32,
    tsc_ticks: u32,
    tsc_start_lo: u32,
    tsc_start_hi: u32,
    peaks: u32,
    out_len: u32,
}

#[repr(C)]
struct Block {
    hdr: Header,
    stat: [Stat; NOPS],
    ring: [Entry; RING],
}

const _: () = assert!(core::mem::size_of::<Header>() == 64);
const _: () = assert!(core::mem::size_of::<Stat>() == 24);
const _: () = assert!(core::mem::size_of::<Entry>() == 40);
const _: () = assert!(core::mem::size_of::<Block>() <= STRIDE);
const _: () = assert!(BASE + crate::FP_CORES as usize * STRIDE <= LIMIT);

extern "C" {
    // cortex-m-rt: the stack runs down from `_stack_start` to `_stack_end`.
    static _stack_end: u32;
    static _stack_start: u32;
}

/// Request-path state; this core runs one request at a time.
struct State {
    blk: *mut Block,
    gseq: u32,
    active: bool,
    t_dwt: u32,
    t_tsc: u64,
    e_cycles: u32,
    e_ticks: u32,
    e_tag: u32,
    e_info: u32,
    e_req_seq: u32,
    e_out_len: u32,
}

static mut ST: State = State {
    blk: core::ptr::null_mut(),
    gseq: 0,
    active: false,
    t_dwt: 0,
    t_tsc: 0,
    e_cycles: 0,
    e_ticks: 0,
    e_tag: 0,
    e_info: 0,
    e_req_seq: 0,
    e_out_len: 0,
};

#[inline(always)]
fn st() -> &'static mut State {
    // SAFETY: touched only from `main` and the request path, never from an
    // interrupt, on a single core.
    unsafe { &mut *core::ptr::addr_of_mut!(ST) }
}

macro_rules! w {
    ($place:expr, $v:expr) => {
        let v = $v;
        // SAFETY: `$place` lies in this core's PSRAM profile block.
        unsafe { write_volatile(core::ptr::addr_of_mut!($place), v) }
    };
}
macro_rules! r {
    ($place:expr) => {
        // SAFETY: as `w!`.
        unsafe { read_volatile(core::ptr::addr_of!($place)) }
    };
}

fn tsc_now() -> u64 {
    // SAFETY: TCON global timer, read-only.
    let (hi, lo) = unsafe {
        (
            read_volatile(TCON_TIMER_HI as *const u32),
            read_volatile(TCON_TIMER_LO as *const u32),
        )
    };
    let add = if (hi & 1) == (lo >> 31) { 0 } else { 1 };
    (u64::from(hi.wrapping_add(add)) << 31) | u64::from(lo)
}

fn fnv1a(p: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in p {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn stack_bounds() -> (usize, usize) {
    // Linker symbols; only their addresses are used.
    (
        addr_of!(_stack_end) as usize,
        addr_of!(_stack_start) as usize,
    )
}

/// Deepest stack use since the last [`paint_stack`].
fn stack_peak() -> u32 {
    let (bottom, top) = stack_bounds();
    let mut w = bottom;
    // SAFETY: [bottom, top) is this core's stack, word aligned.
    while w < top && unsafe { read_volatile(w as *const u32) } == STACK_PAINT {
        w += 4;
    }
    (top - w) as u32
}

/// Fill the stack below this frame, down to the end of `.bss`, with
/// [`STACK_PAINT`]. Interrupts are masked so no exception frame lands in
/// the range being written.
#[inline(never)]
pub fn paint_stack() {
    let (bottom, _) = stack_bounds();
    cortex_m::interrupt::free(|_| {
        let sp = cortex_m::register::msp::read() as usize;
        let end = (sp - 64) & !3;
        let mut w = bottom;
        while w < end {
            // SAFETY: below the live frames, above `.bss`.
            unsafe { write_volatile(w as *mut u32, STACK_PAINT) };
            w += 4;
        }
    });
}

pub fn init(core: u8, pool_cap: u32, sig_stage_len: u32) {
    if core >= crate::FP_CORES {
        return;
    }
    paint_stack();
    let s = st();
    let blk = (BASE + core as usize * STRIDE) as *mut Block;
    let words = blk.cast::<u32>();
    // SAFETY: the block lies in this core's PSRAM profile area.
    unsafe {
        // Magic first, so a reader never trusts a half-built block.
        write_volatile(words, 0);
        cortex_m::asm::dmb();
        for i in 1..core::mem::size_of::<Block>() / 4 {
            write_volatile(words.add(i), 0);
        }
    }
    // SAFETY: as above.
    let b = unsafe { &mut *blk };
    for st in b.stat.iter_mut() {
        w!(st.min, u32::MAX);
    }
    let tsc = tsc_now();
    let (bottom, top) = stack_bounds();
    w!(
        b.hdr.ident,
        VERSION | APP_RUST << 8 | u32::from(core) << 16 | (RING as u32) << 24
    );
    w!(
        b.hdr.layout,
        core::mem::size_of::<Entry>() as u32
            | (core::mem::size_of::<Stat>() as u32) << 8
            | (core::mem::size_of::<Header>() as u32) << 16
            | (NOPS as u32) << 24
    );
    w!(b.hdr.stack_size, (top - bottom) as u32);
    w!(b.hdr.pool_cap, pool_cap);
    w!(b.hdr.sig_stage_len, sig_stage_len);
    w!(b.hdr.boot_tsc_lo, tsc as u32);
    w!(b.hdr.boot_tsc_hi, (tsc >> 32) as u32);
    w!(b.hdr.boot_dwt, crate::cycles());
    // The release profile is opt-level "z".
    w!(b.hdr.flags, 1);
    s.blk = blk;
    s.gseq = 0;
    cortex_m::asm::dmb();
    w!(b.hdr.magic, MAGIC);
    cortex_m::asm::dmb();
}

pub fn begin() {
    let s = st();
    s.active = true;
    s.t_tsc = tsc_now();
    s.t_dwt = crate::cycles();
}

/// Called first thing in `mailbox::respond`: the operation is done, the
/// output not yet visible to the HSM (and so not yet reusable by it).
pub fn end(lane: u8, req: &mailbox::Request, status: u32, out_len: u32) {
    let c = crate::cycles();
    let t = tsc_now();
    let s = st();
    if !s.active {
        return;
    }
    s.e_cycles = c.wrapping_sub(s.t_dwt);
    s.e_ticks = t.wrapping_sub(s.t_tsc) as u32;
    s.e_info = (req.op & 0xFF)
        | (req.key_kind & 0xFF) << 8
        | u32::from(lane) << 16
        | (status & 0xFF) << 24;
    s.e_req_seq = req.seq;
    s.e_out_len = out_len;
    s.e_tag = 0;
    if status != mailbox::STATUS_OK {
        return;
    }
    let mut n = TAG_LEN;
    let off = match req.op {
        mailbox::OP_MLDSA_GENERATE_KEY => mailbox::SLOT_PK_OFFSET,
        mailbox::OP_MLDSA_SIGN | mailbox::OP_MLDSA_VERIFY => mailbox::SLOT_SIG_OFFSET,
        mailbox::OP_SHAKE128 | mailbox::OP_SHAKE256 => {
            n = n.min(out_len as usize);
            mailbox::SLOT_SHAKE_OUT_OFFSET
        }
        _ => return,
    };
    if let Some(p) = mailbox::slot_range(lane, off, n) {
        if n != 0 {
            s.e_tag = fnv1a(p);
        }
    }
}

/// After the response, before the stack is repainted. `pool_used` is the
/// operation's spill-region high-water mark.
pub fn finish(pool_used: u32) {
    let s = st();
    if !s.active || s.blk.is_null() {
        return;
    }
    s.active = false;
    let stk = stack_peak();
    s.gseq = s.gseq.wrapping_add(1);
    let n = s.gseq;
    // SAFETY: set by `init`, this core's block.
    let b = unsafe { &mut *s.blk };
    let e = &mut b.ring[(n as usize - 1) % RING];

    let op = (s.e_info & 0xFF) as usize;
    if (1..=NOPS).contains(&op) {
        let st = &mut b.stat[op - 1];
        let cyc = s.e_cycles;
        w!(st.count, r!(st.count).wrapping_add(1));
        if cyc < r!(st.min) {
            w!(st.min, cyc);
        }
        if cyc > r!(st.max) {
            w!(st.max, cyc);
        }
        let lo = r!(st.sum_lo).wrapping_add(cyc);
        w!(st.sum_hi, r!(st.sum_hi).wrapping_add(u32::from(lo < cyc)));
        w!(st.sum_lo, lo);
    }
    if stk > r!(b.hdr.stack_peak_max) {
        w!(b.hdr.stack_peak_max, stk);
    }
    if pool_used > r!(b.hdr.pool_peak_max) {
        w!(b.hdr.pool_peak_max, pool_used);
    }

    w!(e.gseq, 0);
    cortex_m::asm::dmb();
    w!(e.tag, s.e_tag);
    w!(e.info, s.e_info);
    w!(e.req_seq, s.e_req_seq);
    w!(e.cycles, s.e_cycles);
    w!(e.tsc_ticks, s.e_ticks);
    w!(e.tsc_start_lo, s.t_tsc as u32);
    w!(e.tsc_start_hi, (s.t_tsc >> 32) as u32);
    w!(e.peaks, stk.min(0xFFFF) | pool_used.min(0xFFFF) << 16);
    w!(e.out_len, s.e_out_len);
    cortex_m::asm::dmb();
    w!(e.gseq, n);
    cortex_m::asm::dmb();
    w!(b.hdr.gseq, n);
}
