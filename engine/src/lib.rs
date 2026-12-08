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
//! Reversible mode: every match is replaced by a sentinel
//! `\x00M<n>\x00` (n = global match index for this request) instead of the
//! fixed `***` mask. The caller reads the matched substrings back through
//! `match_count` / `match_text_ptr` / `match_text_len` and substitutes its
//! own reversible token (e.g. `§n§`), storing the secret<->token mapping.
//! `***` is kept as the mask only for callers that do not use the mapping.

use regex::bytes::Regex;
use std::cell::RefCell;

const MASK: &[u8] = b"***";
const SENTINEL_PREFIX: u8 = 0x00;

struct Engine {
    re: Regex,
    window: usize,
}

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = RefCell::new(None);
    static CARRY: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    // Reversible-mode state, cleared by engine_reset / engine_init.
    static MATCH_TEXTS: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    static MATCH_COUNTER: RefCell<usize> = RefCell::new(0);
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
            MATCH_TEXTS.with(|t| t.borrow_mut().clear());
            MATCH_COUNTER.with(|c| *c.borrow_mut() = 0);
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
    MATCH_TEXTS.with(|t| t.borrow_mut().clear());
    MATCH_COUNTER.with(|c| *c.borrow_mut() = 0);
}

/// Number of matches recorded for the current request.
#[no_mangle]
pub unsafe extern "C" fn match_count() -> u32 {
    MATCH_TEXTS.with(|t| t.borrow().len() as u32)
}

/// Pointer to the i-th matched substring (valid until next redact call).
#[no_mangle]
pub unsafe extern "C" fn match_text_ptr(i: u32) -> *const u8 {
    MATCH_TEXTS.with(|t| {
        let t = t.borrow();
        t.get(i as usize).map(|v| v.as_ptr()).unwrap_or(std::ptr::null())
    })
}

/// Length of the i-th matched substring.
#[no_mangle]
pub unsafe extern "C" fn match_text_len(i: u32) -> u32 {
    MATCH_TEXTS.with(|t| {
        let t = t.borrow();
        t.get(i as usize).map(|v| v.len() as u32).unwrap_or(0)
    })
}

fn next_match_id() -> usize {
    MATCH_COUNTER.with(|c| {
        let mut c = c.borrow_mut();
        let id = *c;
        *c += 1;
        id
    })
}

fn push_sentinel(out: &mut Vec<u8>, id: usize) {
    // Emit the reversible token directly as UTF-8 text: §M<id>§
    // (U+00A7 = 0xC2 0xA7). The upstream sees this placeholder, never the
    // real secret; the gateway restores it on the response path.
    out.extend_from_slice("§M".as_bytes());
    for b in id.to_string().bytes() {
        out.push(b);
    }
    out.extend_from_slice("§".as_bytes());
}

/// Redact a complete buffer. Returns output length, or -1 (no engine), -2 (out too small).
#[no_mangle]
pub unsafe extern "C" fn redact_all(ptr: *const u8, len: usize, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let input = std::slice::from_raw_parts(ptr, len);
    let out = ENGINE.with(|e| {
        let engine = e.borrow();
        let Some(engine) = engine.as_ref() else { return None };
        let mut out: Vec<u8> = Vec::with_capacity(input.len());
        let mut last = 0;
        for m in engine.re.find_iter(input) {
            out.extend_from_slice(&input[last..m.start()]);
            let id = next_match_id();
            MATCH_TEXTS.with(|t| t.borrow_mut().push(input[m.start()..m.end()].to_vec()));
            push_sentinel(&mut out, id);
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
            carry.extend_from_slice(input);
            let total = carry.len();
            let safe_end = if is_last != 0 { total } else { total.saturating_sub(engine.window) };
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
                let id = next_match_id();
                MATCH_TEXTS.with(|t| t.borrow_mut().push(carry[m.start()..m.end()].to_vec()));
                push_sentinel(&mut out, id);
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
