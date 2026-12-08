//! opencode-go-policy streaming redaction engine.
//!
//! Rules are passed to `engine_init` as lines of `maxLen<TAB>pattern`.
//! All patterns are combined into a single alternation regex so the whole
//! ruleset is applied in ONE pass over the input (Rust `regex` builds
//! literal prefilters for branches that have them).
//!
//! Reversible mode: every match is replaced by a format-preserving cipher
//! of the SAME length, wrapped in `§...§` so the gateway can locate it on
//! the response path and decrypt it back. The cipher is a keyed Caesar
//! shift over printable ASCII (95 symbols); the key comes from
//! `engine_set_key` (or a built-in default for dev/test). Deterministic,
//! so identical secrets -> identical ciphertext -> upstream prefix cache
//! still hits.

use regex::bytes::Regex;
use std::cell::RefCell;

const DEFAULT_KEY: &[u8] = b"opencode-go-policy-2026";

struct Engine {
    re: Regex,
    window: usize,
}

thread_local! {
    static ENGINE: RefCell<Option<Engine>> = RefCell::new(None);
    static CARRY: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    static KEY: RefCell<Vec<u8>> = RefCell::new(DEFAULT_KEY.to_vec());
}

/// Set the FPE key (any non-empty bytes). Returns 1 on success.
#[no_mangle]
pub unsafe extern "C" fn engine_set_key(key_ptr: *const u8, key_len: usize) -> u32 {
    if key_len == 0 {
        return 0;
    }
    let data = std::slice::from_raw_parts(key_ptr, key_len);
    KEY.with(|k| *k.borrow_mut() = data.to_vec());
    1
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
            CARRY.with(|c| c.borrow_mut().clear());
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

/// Format-preserving cipher over printable ASCII (95 symbols).
/// Returns ciphertext bytes (same length as input).
fn fpe_encrypt(plain: &[u8]) -> Vec<u8> {
    let key = KEY.with(|k| k.borrow().clone());
    // Alphabet: printable ASCII (0x20..=0x7E) minus '|' (0x7C) = 94 symbols.
    // '|' is reserved as the marker delimiter, so it never appears in
    // ciphertext and the restore regex \|[^|]+\| is unambiguous.
    let mut out = Vec::with_capacity(plain.len());
    for (i, &b) in plain.iter().enumerate() {
        if b >= 0x20 && b <= 0x7E && b != b'|' {
            let k = key[i % key.len()];
            let idx = (b - 0x20) as usize - if b > b'|' { 1 } else { 0 };
            // map to 0..94
            let pos = if b < b'|' { (b - 0x20) as usize } else { (b - 0x20) as usize - 1 };
            let shift = (k as usize) % 94;
            let cpos = (pos + shift) % 94;
            let c = if cpos < (b'|' as usize - 0x20) {
                (cpos as u8) + 0x20
            } else {
                (cpos as u8) + 0x21 // skip '|'
            };
            out.push(c);
        } else if b == b'|' {
            // '|' in input: pass through (shouldn't happen for secrets)
            out.push(b);
        } else {
            out.push(b);
        }
    }
    out
}

fn fpe_decrypt(cipher: &[u8]) -> Vec<u8> {
    let key = KEY.with(|k| k.borrow().clone());
    let mut out = Vec::with_capacity(cipher.len());
    for (i, &b) in cipher.iter().enumerate() {
        if b >= 0x20 && b <= 0x7E && b != b'|' {
            let k = key[i % key.len()];
            let pos = if b < b'|' { (b - 0x20) as usize } else { (b - 0x20) as usize - 1 };
            let shift = (k as usize) % 94;
            let ppos = (pos + 94 - shift) % 94;
            let p = if ppos < (b'|' as usize - 0x20) {
                (ppos as u8) + 0x20
            } else {
                (ppos as u8) + 0x21
            };
            out.push(p);
        } else {
            out.push(b);
        }
    }
    out
}

fn push_token(out: &mut Vec<u8>, cipher: &[u8]) {
    out.push(b'|');
    out.extend_from_slice(cipher);
    out.push(b'|');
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
            let cipher = fpe_encrypt(&input[m.start()..m.end()]);
            push_token(&mut out, &cipher);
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
                let cipher = fpe_encrypt(&carry[m.start()..m.end()]);
                push_token(&mut out, &cipher);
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

/// Decrypt a `§cipher§` token. Returns plaintext length, or -1 on error.
/// `token_ptr` must point at the full `§...§` including delimiters.
#[no_mangle]
pub unsafe extern "C" fn decrypt_token(token_ptr: *const u8, token_len: usize, out_ptr: *mut u8, out_cap: usize) -> i32 {
    let data = std::slice::from_raw_parts(token_ptr, token_len);
    // strip | delimiters
    if data.len() < 2 || data[0] != b'|' || data[data.len() - 1] != b'|' {
        return -1;
    }
    let cipher = &data[1..data.len() - 1];
    let plain = fpe_decrypt(cipher);
    if plain.len() > out_cap {
        return -2;
    }
    std::ptr::copy_nonoverlapping(plain.as_ptr(), out_ptr, plain.len());
    plain.len() as i32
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
