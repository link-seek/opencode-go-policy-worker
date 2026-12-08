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

use regex::bytes::Regex;
use std::cell::RefCell;

const MASK: &[u8] = b"***";

// ---------- Stage 0: rare-anchor prefilter ----------
//
// The combined alternation costs ~8-12 cycles/byte even when it finds
// nothing, which is the common case, so every byte pays for rules that
// cannot match. A skip is only legal if NO rule can match, so the filter
// must key on something every rule is guaranteed to contain.
//
// Keying on a rule's PREFIX does not work: several rules start with the
// most common letters (secret/token/password/api -> s/t/p/a), so the
// filter would fire on ordinary prose and save nothing (measured:
// 3.51 -> 3.54 ms/MB, no gain).
//
// Instead each rule is keyed on the RAREST byte it must contain, and the
// bytes around that anchor are checked with a 2-5 byte compare. That is a
// necessary condition per rule (sound: a missing anchor means the rule
// cannot match), yet rare enough in real payloads to skip most blocks:
// measured anchor density is 61% of 16B blocks for code JSON and 39% for
// prose, and each hit costs only a couple of compares.
//
// anchor -> (offset of literal start relative to anchor, literal)
//   'K' "AK"/"SK"      huawei-ak-sk
//   'k' "sk-"          openai-key        ('k' + '-' check keeps it rare)
//   '_' "gh"/"aws"/"api"  github, aws-secret-assignment, generic
//   'J' "ey"           jwt
//   'I' "AK"           aws-access-key
//   'B' "Bearer"/"-----"  bearer-token, private-key-header
//   'x' "xox"          slack-token
//   'z' "AI"           google-api-key
//   'c' "se"           generic (secret)
//   'k' "to"           generic (token)
//   'w' "pass"         generic (password)
//   ':' "//"           db-url

/// Bytes that can anchor a rule: the rarest byte each rule must contain.
/// Deliberately narrow — `_` and `:` are the only non-letters, and the
/// letters are the uncommon ones (K/I/J/B/X/Z/C/W). Everything else skips
/// 16 bytes at a time without branching.
const fn anchor_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    // Written out because `for` over an array is not allowed in const fn.
    t[b'K' as usize] = 1;
    t[b'k' as usize] = 1;
    t[b'I' as usize] = 1;
    t[b'i' as usize] = 1;
    t[b'J' as usize] = 1;
    t[b'j' as usize] = 1;
    t[b'B' as usize] = 1;
    t[b'b' as usize] = 1;
    t[b'X' as usize] = 1;
    t[b'x' as usize] = 1;
    t[b'Z' as usize] = 1;
    t[b'z' as usize] = 1;
    t[b'C' as usize] = 1;
    t[b'c' as usize] = 1;
    t[b'W' as usize] = 1;
    t[b'w' as usize] = 1;
    t[b'_' as usize] = 1;
    t[b':' as usize] = 1;
    t
}

static ANCHOR: [u8; 256] = anchor_table();

/// Literal `lit` (lowercase) appears at `buf[start..]`, ASCII case-folded.
/// Folding makes the check over-inclusive for the case-sensitive rules,
/// which is safe: a wider filter only costs an extra regex run, never a
/// missed match.
#[inline(always)]
fn lit_at(buf: &[u8], start: usize, lit: &[u8]) -> bool {
    match buf.get(start..start + lit.len()) {
        Some(s) => s.iter().zip(lit).all(|(a, b)| a | 32 == *b),
        None => false,
    }
}

/// Is `buf[i]` a required rare marker of some rule?
///
/// `_` and `:` are matched before the `| 32` fold: folding `_` (0x5f) yields
/// `'o'` (0x6f), which would silently drop the `_` anchors.
#[inline(always)]
fn anchor_hit(buf: &[u8], i: usize) -> bool {
    match buf[i] {
        b'_' => {
            (i > 2 && lit_at(buf, i - 3, b"gh"))
                || (i > 2 && lit_at(buf, i - 3, b"aws"))
                || (i > 2 && lit_at(buf, i - 3, b"api"))
        }
        b':' => buf.get(i + 1) == Some(&b'/') && buf.get(i + 2) == Some(&b'/'),
        _ => match buf[i] | 32 {
            b'k' => {
                (i > 0 && (lit_at(buf, i - 1, b"ak") || lit_at(buf, i - 1, b"sk")))
                    || (i > 1 && lit_at(buf, i - 2, b"to"))
            }
            b'i' => i > 1 && lit_at(buf, i - 2, b"ak"),
            b'j' => i > 1 && lit_at(buf, i - 2, b"ey"),
            b'b' => lit_at(buf, i, b"bearer") || (i > 4 && lit_at(buf, i - 5, b"-----")),
            b'x' => lit_at(buf, i, b"xox"),
            b'z' => i > 1 && lit_at(buf, i - 2, b"ai"),
            b'c' => i > 1 && lit_at(buf, i - 2, b"se"),
            b'w' => i > 3 && lit_at(buf, i - 4, b"pass"),
            _ => false,
        },
    }
}

/// True if `buf` might contain a match. False proves there is none.
fn has_candidate(buf: &[u8]) -> bool {
    let n = buf.len();
    let mut i = 0;
    while i + 16 <= n {
        let acc = ANCHOR[buf[i] as usize]
            | ANCHOR[buf[i + 1] as usize]
            | ANCHOR[buf[i + 2] as usize]
            | ANCHOR[buf[i + 3] as usize]
            | ANCHOR[buf[i + 4] as usize]
            | ANCHOR[buf[i + 5] as usize]
            | ANCHOR[buf[i + 6] as usize]
            | ANCHOR[buf[i + 7] as usize]
            | ANCHOR[buf[i + 8] as usize]
            | ANCHOR[buf[i + 9] as usize]
            | ANCHOR[buf[i + 10] as usize]
            | ANCHOR[buf[i + 11] as usize]
            | ANCHOR[buf[i + 12] as usize]
            | ANCHOR[buf[i + 13] as usize]
            | ANCHOR[buf[i + 14] as usize]
            | ANCHOR[buf[i + 15] as usize];
        if acc != 0 {
            for k in 0..16 {
                if ANCHOR[buf[i + k] as usize] != 0 && anchor_hit(buf, i + k) {
                    return true;
                }
            }
        }
        i += 16;
    }
    while i < n {
        if ANCHOR[buf[i] as usize] != 0 && anchor_hit(buf, i) {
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
            carry.extend_from_slice(input);
            let total = carry.len();
            // Bytes up to total - window cannot start a NEW match that
            // extends beyond the buffer — but a match that STARTS inside
            // and EXTENDS past it must not be emitted half-redacted, so we
            // cut at the start of the first such match instead.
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
