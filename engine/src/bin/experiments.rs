// Architecture experiments for the combined-rules slowdown.
//
// Findings so far: each rule alone is fast (<1ms/MB), but the 15-branch
// alternation is ~770ms/MB — the lazy DFA cache thrashes on the union and
// the meta engine falls back to the PikeVM (~1.3MB/s).
//
// Experiments:
//   1. per-rule pass total (15 separate find_iter scans)
//   2. combined with dfa_size_limit bumped (does a bigger cache fix it?)
//   3. combined with ASCII-only word boundaries (?-u:\b)
//   4. grouped: literal-prefixed rules combined + prefix-less rules separate

use regex::bytes::{Regex, RegexBuilder};
use std::time::Instant;

fn timeit(name: &str, re: &Regex, payload: &[u8]) -> f64 {
    let t = Instant::now();
    let n = re.find_iter(payload).count();
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    println!("{:>52}  {:>8.2} ms  {} matches", name, ms, n);
    ms
}

fn build(pat: &str, dfa: Option<usize>) -> Regex {
    let mut b = RegexBuilder::new(pat);
    if let Some(limit) = dfa {
        b.dfa_size_limit(limit);
    }
    b.build().unwrap()
}

fn main() {
    let rules_raw = std::fs::read_to_string("../benchmark/rules.txt").unwrap();
    let rules: Vec<String> = rules_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split_once('\t').unwrap().1.trim().to_string())
        .collect();
    let payload = std::fs::read("../benchmark/payloads/chat-1MB.json").unwrap();
    println!("payload: {} KB\n", payload.len() / 1024);

    // 1. per-rule passes, total
    let mut total = 0.0;
    for p in &rules {
        let re = build(p, None);
        total += timeit(&format!("single: {}", &p[..p.len().min(40)]), &re, &payload);
    }
    println!("{:>52}  {:>8.2} ms", "TOTAL 15 separate passes", total);

    // 2. combined, default vs bigger DFA cache
    let combined = format!("(?:{})", rules.iter().map(|p| format!("({p})")).collect::<Vec<_>>().join("|"));
    println!();
    timeit("combined (default dfa_size_limit)", &build(&combined, None), &payload);
    timeit("combined (dfa_size_limit=64MB)", &build(&combined, Some(64 << 20)), &payload);
    timeit("combined (dfa_size_limit=256MB)", &build(&combined, Some(256 << 20)), &payload);

    // 3. combined with ASCII word boundaries
    let ascii_rules: Vec<String> = rules.iter().map(|p| p.replace("\\b", "(?-u:\\b)")).collect();
    let combined_ascii = format!("(?:{})", ascii_rules.iter().map(|p| format!("({p})")).collect::<Vec<_>>().join("|"));
    println!();
    timeit("combined, (?-u:\\b) ASCII boundaries", &build(&combined_ascii, None), &payload);

    // 4. grouped: literal-prefixed combined + prefix-less separate
    println!();
    let prefixless = ["\\b1[3-9][0-9]{9}\\b", "\\b[0-9]{17}[0-9Xx]\\b", "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,}\\.[A-Za-z]{2,10}"];
    let prefixed: Vec<String> = rules.iter().filter(|p| !prefixless.contains(&p.as_str())).cloned().collect();
    let grouped = format!("(?:{})", prefixed.iter().map(|p| format!("({p})")).collect::<Vec<_>>().join("|"));
    let mut grouped_total = timeit("grouped: 12 literal-prefixed rules combined", &build(&grouped, None), &payload);
    for p in &prefixless {
        let re = build(p, None);
        grouped_total += timeit(&format!("grouped: separate {}", &p[..p.len().min(40)]), &re, &payload);
    }
    println!("{:>52}  {:>8.2} ms", "TOTAL grouped approach", grouped_total);
}
