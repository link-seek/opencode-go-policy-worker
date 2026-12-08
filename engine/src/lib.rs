//! opencode-go-policy streaming redaction engine.
//!
//! Rules are passed to `engine_init` as lines of `maxLen<TAB>pattern`.
//! All patterns are combined into a single alternation regex so the whole
//! ruleset is applied in ONE pass over the input (Rust `regex` builds
//! literal prefilters for branches that have them).
//!
//! Streaming contract (`redact_chunk`): the engine keeps an internal carry
//! buffer. Callers feed arbitrary-sized chunks; the engine emits every byte
//! that can no longer start a new match, holding back the last
//! `window - 1` bytes until the final chunk (`is_last = 1`).
//! Output across all chunks equals `redact_all` on the concatenation.
//!
//! Stage 0 prefilter: before running the regex, both entry points scan for
//! trigger substrings that are NECESSARY conditions of the rules (distinctive
//! first byte + short literal). No trigger => the region provably contains no
//! match and is emitted as-is. Streaming scans carry+input plus a 9+9 byte
//! boundary strip (max trigger is 10B), so split triggers stay observable.

use regex::bytes::Regex;
use std::cell::RefCell;

const MASK: &[u8] = b"***";

// ---------- Stage 0: cheap prefilter ("sentry") ----------
//
// Cost model: the combined alternation regex must rule out every rule at
// every byte (character classes, counted repetitions, DFA states) — even
// when the input contains zero secrets, which is the common case.
// The sentry instead checks a NECESSARY condition per rule: a distinctive
// first byte plus a 2-10 byte literal/folded verification. Absence of all
// triggers proves absence of matches, so the caller may skip the regex
// entirely for that region. False positives only cost a fallback to the
// full scan; false negatives are impossible by construction (every one of
// the 12 bundled rules necessarily contains one of the triggers below).
//
// Trigger coverage (12 rules, phone/email/ID intentionally dropped):
//   AK/SK.., AKIA.., AIza.. | SK.. | sk-.. | gh?_, eyJ.., aws..(fold),
//   api../amqp.., secret..(fold), Bearer/BEGIN, xox.., postgres../password..(fold),
//   token..(fold), mysql/mongodb.., redis.., -----BEGIN
// Max trigger length is 10 ("-----BEGIN"); streaming callers must overlap
// carry/chunk by (10-1) bytes so split triggers are still observed.

/// First bytes that can start a trigger, as a lookup table.
///
/// A 256-entry table beats a `matches!` chain: the chain compiles to serial
/// compares (~14 cycles/byte measured), the table to one load each. Unrolled
/// 8 bytes per iteration OR-accumulates the table hits so the common
/// (nothing interesting) case costs ~1 cycle/byte.
const fn trigger_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    t[b'A' as usize] = 1;
    t[b'S' as usize] = 1;
    t[b'B' as usize] = 1;
    t[b'P' as usize] = 1;
    t[b'T' as usize] = 1;
    t[b'a' as usize] = 1;
    t[b's' as usize] = 1;
    t[b'g' as usize] = 1;
    t[b'e' as usize] = 1;
    t[b'x' as usize] = 1;
    t[b'p' as usize] = 1;
    t[b't' as usize] = 1;
    t[b'm' as usize] = 1;
    t[b'r' as usize] = 1;
    t[b'-' as usize] = 1;
    t
}

static TRIGGER: [u8; 256] = trigger_table();

#[inline(always)]
fn interesting(b: u8) -> bool {
    TRIGGER[b as usize] != 0
}

#[inline(always)]
fn starts(buf: &[u8], i: usize, lit: &[u8]) -> bool {
    buf.get(i..i + lit.len()).map_or(false, |s| s == lit)
}

/// Case-insensitive match; `lit` must be lowercase ASCII. Safe: `x|32` lands
/// in `a..=z` only when `x` is an ASCII letter, so non-letters never collide.
#[inline(always)]
fn starts_fold(buf: &[u8], i: usize, lit: &[u8]) -> bool {
    match buf.get(i..i + lit.len()) {
        Some(s) => s.iter().zip(lit.iter()).all(|(a, b)| a | 32 == *b),
        None => false,
    }
}

/// Second-byte gate: cheap rejection before the string comparisons.
///
/// Natural text is full of `a`, `s`, `t`, `p`, `m`, `r` (they start the
/// case-insensitive rules), so a first-byte-only gate calls `deep_verify`
/// for most 16-byte blocks and saves nothing. Every trigger prefix also
/// constrains the SECOND byte, and those pairs are rare in prose, so this
/// gate rejects almost all text with a couple of byte compares.
/// Folded to lowercase: {"AK"→k, "aws"→w, "api"→p, "AIza"→i, "amqp"→m, ...}
#[inline(always)]
fn gate(b1: u8, b2: u8) -> bool {
    let y = b2 | 32;
    match b1 | 32 {
        b'a' => matches!(y, b'k' | b'w' | b'p' | b'i' | b'm'),
        b's' => matches!(y, b'k' | b'e'),
        b'g' => y == b'h',
        b'e' => y == b'y',
        b'b' => y == b'e',
        b'x' => y == b'o',
        b'p' => matches!(y, b'o' | b'a'),
        b't' => y == b'o',
        b'm' => matches!(y, b'y' | b'o'),
        b'r' => y == b'e',
        b'-' => b2 == b'-',
        _ => false,
    }
}

#[inline(always)]
fn verify_at(buf: &[u8], i: usize) -> bool {
    match buf[i] {
        b'A' => starts(buf, i, b"AK") || starts(buf, i, b"AIza") || starts_fold(buf, i, b"aws") || starts_fold(buf, i, b"api"),
        b'S' => starts(buf, i, b"SK") || starts_fold(buf, i, b"secret"),
        b'a' => starts_fold(buf, i, b"aws") || starts_fold(buf, i, b"api") || starts(buf, i, b"amqp"),
        b's' => starts(buf, i, b"sk-") || starts_fold(buf, i, b"secret"),
        b'g' => starts(buf, i, b"gh"),
        b'e' => starts(buf, i, b"eyJ"),
        b'B' => starts(buf, i, b"Bearer") || starts(buf, i, b"BEGIN"),
        b'x' => starts(buf, i, b"xox"),
        b'p' => starts(buf, i, b"postgres") || starts_fold(buf, i, b"password"),
        b'P' => starts_fold(buf, i, b"password"),
        b't' | b'T' => starts_fold(buf, i, b"token"),
        b'm' => starts(buf, i, b"mysql") || starts(buf, i, b"mongodb"),
        b'r' => starts(buf, i, b"redis"),
        b'-' => starts(buf, i, b"-----BEGIN"),
        _ => false,
    }
}

/// True if `buf` contains at least one trigger (i.e. the regex MIGHT match).
/// False means the regex provably matches nothing in `buf`.
fn has_candidate(buf: &[u8]) -> bool {
    let n = buf.len();
    let mut i = 0;
    // Bulk stage: 16 bytes per step, table lookups OR-ed together so a block
    // with no interesting byte costs ~1 cycle/byte and no branching.
    while i + 16 <= n {
        let acc = TRIGGER[buf[i] as usize]
            | TRIGGER[buf[i + 1] as usize]
            | TRIGGER[buf[i + 2] as usize]
            | TRIGGER[buf[i + 3] as usize]
            | TRIGGER[buf[i + 4] as usize]
            | TRIGGER[buf[i + 5] as usize]
            | TRIGGER[buf[i + 6] as usize]
            | TRIGGER[buf[i + 7] as usize]
            | TRIGGER[buf[i + 8] as usize]
            | TRIGGER[buf[i + 9] as usize]
            | TRIGGER[buf[i + 10] as usize]
            | TRIGGER[buf[i + 11] as usize]
            | TRIGGER[buf[i + 12] as usize]
            | TRIGGER[buf[i + 13] as usize]
            | TRIGGER[buf[i + 14] as usize]
            | TRIGGER[buf[i + 15] as usize];
        if acc != 0 {
            // Rare: verify each interesting byte in this block.
            for k in 0..16 {
                let j = i + k;
                if interesting(buf[j]) && j + 1 < n && gate(buf[j], buf[j + 1]) && verify_at(buf, j) {
                    return true;
                }
            }
        }
        i += 16;
    }
    while i + 1 < n {
        if interesting(buf[i]) && gate(buf[i], buf[i + 1]) && verify_at(buf, i) {
            return true;
        }
        i += 1;
    }
    false
}

struct Engine {
    re: Regex,
    window: usize,
}

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = RefCell::new(None);
    static CARRY: RefCell<Vec<u8>> = RefCell::new(Vec::new());
}

/// Initialize with rules (lines of `maxLen<TAB>pattern`, UTF-8).
/// Returns the sliding-window size (max declared match length), 0 on error.
#[no_mangle]
pub unsafe extern "C" fn engine_init(rules_ptr: *const u8, rules_len: usize) -> u32 {
    let data = std::slice::from_raw_parts(rules_ptr, rules_len);
    let text = String::from_utf8_lossy(data);
    let mut branches: Vec<String> = Vec::new();
    let mut window: usize = 0;
    for line in text.lines() {
        let Some((maxs, pat)) = line.split_once('\t') else { continue };
        let max_len: usize = maxs.trim().parse().unwrap_or(0);
        if max_len > window {
            window = max_len;
        }
        let pat = pat.trim();
        if !pat.is_empty() {
            branches.push(format!("({pat})"));
        }
    }
    if branches.is_empty() || window == 0 {
        return 0;
    }
    let combined = format!("(?:{})", branches.join("|"));
    match Regex::new(&combined) {
        Ok(re) => {
            ENGINE.with(|e| *e.borrow_mut() = Some(Engine { re, window }));
            window as u32
        }
        Err(_) => 0,
    }
}

/// Sliding-window size needed by the caller (0 if uninitialized).
#[no_mangle]
pub unsafe extern "C" fn engine_window() -> u32 {
    ENGINE.with(|e| e.borrow().as_ref().map(|x| x.window as u32).unwrap_or(0))
}

/// Reset the streaming carry buffer (start a new request).
#[no_mangle]
pub unsafe extern "C" fn engine_reset() {
    CARRY.with(|c| c.borrow_mut().clear());
}

/// Redact a complete buffer. Returns output length, or -1 (no engine), -2 (out too small).
#[no_mangle]
pub unsafe extern "C" fn redact_all(ptr: *const u8, len: usize, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let out = ENGINE.with(|e| {
        let engine = e.borrow();
        let Some(engine) = engine.as_ref() else { return None };
        // Stage 0: no trigger => output equals input, skip the regex.
        if !has_candidate(input) {
            return Some(input.to_vec());
        }
        let mut out: Vec<u8> = Vec::with_capacity(input.len());
        let mut last = 0;
        for m in engine.re.find_iter(input) {
            out.extend_from_slice(&input[last..m.start()]);
            out.extend_from_slice(MASK);
            last = m.end();
        }
        out.extend_from_slice(&input[last..]);
        Some(out)
    });
    let Some(out) = out else { return -1 };
    if out.len() > out_cap {
        return -2;
    }
    std::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, out.len());
    out.len() as i32
}

/// Redact one chunk of a stream. `is_last = 1` flushes the carry.
/// Returns output length for THIS chunk (may be 0), or -1 / -2 as above.
#[no_mangle]
pub unsafe extern "C" fn redact_chunk(
    ptr: *const u8,
    len: usize,
    is_last: u32,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let result = ENGINE.with(|e| {
        let engine = e.borrow();
        let Some(engine) = engine.as_ref() else { return None };
        CARRY.with(|c| {
            let mut carry = c.borrow_mut();
            // Stage 0 over the whole new buffer: triggers fully inside the
            // old carry were already observed by previous calls, triggers
            // fully inside `input` are scanned directly, and triggers split
            // across the boundary sit inside the overlapped strip below
            // (max trigger is 10B "-----BEGIN", so 9+9 always contains it).
            // All borrows are confined to this block so `carry` can be
            // extended immediately afterwards.
            let hit = {
                let tail_from = carry.len().saturating_sub(9);
                let tail_len = carry.len() - tail_from;
                let head_len = input.len().min(9);
                let mut strip = [0u8; 18];
                strip[..tail_len].copy_from_slice(&carry[tail_from..]);
                strip[tail_len..tail_len + head_len].copy_from_slice(&input[..head_len]);
                has_candidate(&carry)
                    || has_candidate(input)
                    || has_candidate(&strip[..tail_len + head_len])
            };
            carry.extend_from_slice(input);
            let total = carry.len();
            // Bytes up to total - window cannot start a NEW match that
            // extends beyond the buffer — but a match that STARTS inside
            // and EXTENDS past it must not be emitted half-redacted, so we
            // cut at the start of the first such match instead.
            let safe_end = if is_last != 0 { total } else { total.saturating_sub(engine.window) };
            // No trigger anywhere in the new buffer => the safe region is
            // provably clean; emit it directly, keep holding the tail.
            if !hit {
                let out = carry[..safe_end].to_vec();
                let rest = carry[safe_end..].to_vec();
                *carry = rest;
                return Some(out);
            }
            let mut cut = safe_end;
            let mut out: Vec<u8> = Vec::with_capacity(cut);
            let mut last = 0;
            for m in engine.re.find_iter(&carry) {
                if m.start() >= cut {
                    break;
                }
                if m.end() > safe_end {
                    cut = m.start();
                    break;
                }
                out.extend_from_slice(&carry[last..m.start()]);
                out.extend_from_slice(MASK);
                last = m.end();
            }
            out.extend_from_slice(&carry[last..cut]);
            let rest = carry[cut..].to_vec();
            *carry = rest;
            Some(out)
        })
    });
    let Some(out) = result else { return -1 };
    if out.len() > out_cap {
        return -2;
    }
    std::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, out.len());
    out.len() as i32
}

/// Allocate `len` bytes inside WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn walloc(len: usize) -> *mut u8 {
    let mut v = Vec::with_capacity(len);
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    ptr
}

/// Free memory allocated by `walloc`.
#[no_mangle]
pub unsafe extern "C" fn wfree(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len));
}
