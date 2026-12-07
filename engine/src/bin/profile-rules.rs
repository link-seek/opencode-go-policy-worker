// Per-rule profiling: find which of the 15 rules is pathological.
// Reads rules.txt (maxLen<TAB>pattern per line) + a payload file.

use regex::bytes::Regex;
use std::time::Instant;

fn main() {
    let rules_raw = std::fs::read_to_string("../benchmark/rules.txt").unwrap();
    let rules: Vec<(String, String)> = rules_raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (max, pat) = l.split_once('\t').unwrap();
            (pat.trim().to_string(), max.trim().to_string())
        })
        .collect();
    let payload = std::fs::read("../benchmark/payloads/chat-1MB.json").unwrap();
    println!("payload: {} KB, {} rules", payload.len() / 1024, rules.len());

    let mut branches = Vec::new();
    for (pattern, max_len) in &rules {
        let re = Regex::new(pattern).unwrap();
        let t = Instant::now();
        let n = re.find_iter(&payload).count();
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        println!("{:>32} (max {})  {:>8.2} ms  {} matches", pattern, max_len, ms, n);
        branches.push(format!("({pattern})"));
    }

    let combined = Regex::new(&format!("(?:{})", branches.join("|"))).unwrap();
    let t = Instant::now();
    let n = combined.find_iter(&payload).count();
    println!("{:>34}  {:>8.2} ms  {} matches  [combined]", "ALL", t.elapsed().as_secs_f64() * 1000.0, n);

    for skip_idx in 0..rules.len() {
        let kept: Vec<String> = rules
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip_idx)
            .map(|(_, (p, _))| format!("({p})"))
            .collect();
        let re = Regex::new(&format!("(?:{})", kept.join("|"))).unwrap();
        let t = Instant::now();
        re.find_iter(&payload).count();
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        if ms > 10.0 {
            println!("combined WITHOUT rule[{}] = {:.2} ms  <-- CULPRIT", skip_idx, ms);
        }
    }
}
