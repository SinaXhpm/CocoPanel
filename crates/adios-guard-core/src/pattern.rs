//! Multi-pattern search with a dense Aho-Corasick automaton.
//!
//! Every input byte costs one table lookup, whatever the number of patterns.
//! Bytes are first mapped to equivalence classes, which keeps the table small.
//! Two options remove the need to copy or normalize input:
//! * `fold_case` makes ASCII letters match either case.
//! * `skip_whitespace` makes ASCII whitespace invisible, so `eval (` matches
//!   the pattern `eval(`. Patterns must not contain whitespace in that mode.
//!
//! Matching states are numbered first, so the hot loop checks for a match
//! with one comparison.

use crate::Result;
use std::collections::VecDeque;

const NONE: u32 = u32::MAX;
/// Byte class of skipped whitespace.
const WS_CLASS: u8 = 1;
pub const MAX_STATES: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Matcher {
    classes: [u8; 256],
    stride: usize,
    /// Transitions, already multiplied by `stride`.
    trans: Vec<u32>,
    start: u32,
    /// States below this (premultiplied) value have matches.
    match_limit: u32,
    /// For matching state `i` (in stride units), `matches[match_start[i]..match_start[i+1]]`.
    match_start: Vec<u32>,
    matches: Vec<u32>,
    pattern_lens: Vec<u32>,
}

/// The automaton position between calls of [`Matcher::scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanState(u32);

impl Matcher {
    pub fn new<P: AsRef<[u8]>>(
        patterns: &[P],
        fold_case: bool,
        skip_whitespace: bool,
    ) -> Result<Self> {
        if patterns.is_empty() || patterns.len() > u16::MAX as usize {
            return Err("need 1 to 65535 patterns".into());
        }
        let fold = |b: u8| if fold_case { b.to_ascii_lowercase() } else { b };
        let is_ws = |b: u8| skip_whitespace && b.is_ascii_whitespace();

        // Byte classes: 0 = bytes in no pattern, 1 = skipped whitespace, then one per distinct byte.
        let mut classes = [0u8; 256];
        let mut next_class: u16 = 2;
        for p in patterns {
            let p = p.as_ref();
            if p.is_empty() {
                return Err("empty pattern".into());
            }
            for &b in p {
                if is_ws(b) {
                    return Err("pattern contains whitespace while whitespace is skipped".into());
                }
                let f = fold(b) as usize;
                if classes[f] == 0 {
                    if next_class > 255 {
                        return Err("too many distinct pattern bytes".into());
                    }
                    classes[f] = next_class as u8;
                    next_class += 1;
                }
            }
        }
        if fold_case {
            for b in b'A'..=b'Z' {
                classes[b as usize] = classes[b.to_ascii_lowercase() as usize];
            }
        }
        if skip_whitespace {
            for b in 0u8..=255 {
                if b.is_ascii_whitespace() {
                    classes[b as usize] = WS_CLASS;
                }
            }
        }
        let stride = next_class as usize;

        // Trie.
        let mut trans: Vec<u32> = vec![NONE; stride];
        let mut outputs: Vec<Vec<u32>> = vec![Vec::new()];
        for (pid, p) in patterns.iter().enumerate() {
            let mut s = 0usize;
            for &b in p.as_ref() {
                let c = classes[b as usize] as usize;
                let t = trans[s * stride + c];
                s = if t == NONE {
                    let n = outputs.len();
                    if n >= MAX_STATES {
                        return Err("pattern set too large".into());
                    }
                    trans[s * stride + c] = n as u32;
                    trans.extend(std::iter::repeat_n(NONE, stride));
                    outputs.push(Vec::new());
                    n
                } else {
                    t as usize
                };
            }
            outputs[s].push(pid as u32);
        }

        // Failure links, filled into a complete DFA in breadth-first order.
        let n = outputs.len();
        let mut fail = vec![0u32; n];
        let mut queue = VecDeque::new();
        for slot in trans.iter_mut().take(stride) {
            if *slot == NONE {
                *slot = 0;
            } else {
                fail[*slot as usize] = 0;
                queue.push_back(*slot);
            }
        }
        while let Some(s) = queue.pop_front() {
            let s = s as usize;
            for c in 0..stride {
                let t = trans[s * stride + c];
                let via_fail = trans[fail[s] as usize * stride + c];
                if t == NONE {
                    trans[s * stride + c] = via_fail;
                } else {
                    fail[t as usize] = via_fail;
                    let inherited = outputs[via_fail as usize].clone();
                    outputs[t as usize].extend(inherited);
                    queue.push_back(t);
                }
            }
        }
        // Whitespace keeps the current state.
        if skip_whitespace {
            for s in 0..n {
                trans[s * stride + WS_CLASS as usize] = s as u32;
            }
        }

        // Renumber: matching states first.
        let mut order: Vec<usize> = (0..n).filter(|&s| !outputs[s].is_empty()).collect();
        let match_count = order.len();
        order.extend((0..n).filter(|&s| outputs[s].is_empty()));
        let mut new_id = vec![0u32; n];
        for (new, &old) in order.iter().enumerate() {
            new_id[old] = new as u32;
        }
        let mut dense = vec![0u32; n * stride];
        let mut match_start = Vec::with_capacity(match_count + 1);
        let mut matches = Vec::new();
        for (new, &old) in order.iter().enumerate() {
            for c in 0..stride {
                let t = trans[old * stride + c] as usize;
                dense[new * stride + c] = new_id[t] * stride as u32;
            }
            if new < match_count {
                match_start.push(matches.len() as u32);
                let mut out = outputs[old].clone();
                out.sort_unstable();
                out.dedup();
                matches.extend(out);
            }
        }
        match_start.push(matches.len() as u32);

        Ok(Matcher {
            classes,
            stride,
            trans: dense,
            start: new_id[0] * stride as u32,
            match_limit: (match_count * stride) as u32,
            match_start,
            matches,
            pattern_lens: patterns.iter().map(|p| p.as_ref().len() as u32).collect(),
        })
    }

    pub fn start(&self) -> ScanState {
        ScanState(self.start)
    }

    pub fn pattern_len(&self, pid: u32) -> usize {
        self.pattern_lens[pid as usize] as usize
    }

    /// Size of the transition table in bytes.
    pub fn table_bytes(&self) -> usize {
        self.trans.len() * 4
    }

    /// Feeds `hay`, calling `on_match(pattern_id, end_offset)` for every
    /// occurrence. `base` is added to offsets so chunked input reports file
    /// positions. Returning `false` from `on_match` stops the scan early.
    #[inline]
    pub fn scan<F: FnMut(u32, usize) -> bool>(
        &self,
        state: &mut ScanState,
        hay: &[u8],
        base: usize,
        mut on_match: F,
    ) -> bool {
        let mut s = state.0;
        let trans = &self.trans[..];
        let classes = &self.classes;
        for (i, &b) in hay.iter().enumerate() {
            let class = classes[b as usize];
            s = trans[s as usize + class as usize];
            // Skipped whitespace keeps the state, so it must not repeat a match.
            if s < self.match_limit && class != WS_CLASS {
                let id = s as usize / self.stride;
                let (lo, hi) = (
                    self.match_start[id] as usize,
                    self.match_start[id + 1] as usize,
                );
                for &pid in &self.matches[lo..hi] {
                    if !on_match(pid, base + i + 1) {
                        state.0 = s;
                        return false;
                    }
                }
            }
        }
        state.0 = s;
        true
    }

    /// One transition, for callers that run their own loop. Returns the new
    /// state and whether it reports matches (see [`Matcher::matches_at`]).
    #[inline(always)]
    pub fn step(&self, state: ScanState, b: u8) -> (ScanState, bool) {
        let class = self.classes[b as usize];
        let s = self.trans[state.0 as usize + class as usize];
        (ScanState(s), s < self.match_limit && class != WS_CLASS)
    }

    /// Pattern IDs reported by a matching state.
    #[inline]
    pub fn matches_at(&self, state: ScanState) -> &[u32] {
        let id = state.0 as usize / self.stride;
        match (self.match_start.get(id), self.match_start.get(id + 1)) {
            (Some(&lo), Some(&hi)) => &self.matches[lo as usize..hi as usize],
            _ => &[],
        }
    }

    /// All `(pattern_id, end_offset)` pairs in `hay`.
    pub fn find_all(&self, hay: &[u8]) -> Vec<(u32, usize)> {
        let mut v = Vec::new();
        let mut st = self.start();
        self.scan(&mut st, hay, 0, |p, e| {
            v.push((p, e));
            true
        });
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference matcher: every occurrence of every pattern, after optional normalization.
    fn naive(patterns: &[&str], hay: &str, fold: bool) -> Vec<(u32, usize)> {
        let h: Vec<u8> = hay
            .bytes()
            .map(|b| if fold { b.to_ascii_lowercase() } else { b })
            .collect();
        let mut v = Vec::new();
        for end in 1..=h.len() {
            for (pid, p) in patterns.iter().enumerate() {
                let p: Vec<u8> = p
                    .bytes()
                    .map(|b| if fold { b.to_ascii_lowercase() } else { b })
                    .collect();
                if p.len() <= end && h[end - p.len()..end] == p[..] {
                    v.push((pid as u32, end));
                }
            }
        }
        v
    }

    #[test]
    fn matches_overlapping_patterns_like_naive_search() {
        let pats = ["he", "she", "his", "hers", "e", "ushe"];
        let hay = "ushers his hershe sHE";
        let m = Matcher::new(&pats, false, false).unwrap();
        let mut got = m.find_all(hay.as_bytes());
        got.sort();
        let mut want = naive(&pats, hay, false);
        want.sort();
        assert_eq!(got, want);

        let m = Matcher::new(&pats, true, false).unwrap();
        let mut got = m.find_all(hay.as_bytes());
        got.sort();
        let mut want = naive(&pats, hay, true);
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn pseudo_random_inputs_agree_with_naive_search() {
        let pats = ["ab", "aab", "bba", "abab", "b", "baaa"];
        let mut x: u32 = 0x1234_5678;
        for _ in 0..200 {
            let mut hay = String::new();
            for _ in 0..64 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                hay.push(if x & 1 == 0 { 'a' } else { 'b' });
            }
            let m = Matcher::new(&pats, false, false).unwrap();
            let mut got = m.find_all(hay.as_bytes());
            got.sort();
            let mut want = naive(&pats, &hay, false);
            want.sort();
            assert_eq!(got, want, "{hay}");
        }
    }

    #[test]
    fn whitespace_is_invisible() {
        let m = Matcher::new(&["eval(base64_decode("], true, true).unwrap();
        assert_eq!(m.find_all(b"x = EVAL (\n\tbase64_decode ( $a));").len(), 1);
        assert!(m.find_all(b"evalbase64_decode(").is_empty());
        assert!(Matcher::new(&["a b"], false, true).is_err());
    }

    #[test]
    fn chunked_scan_finds_matches_across_boundaries() {
        let m = Matcher::new(&["needle"], false, false).unwrap();
        let mut st = m.start();
        let mut hits = Vec::new();
        for (i, chunk) in [&b"xxnee"[..], b"dlexx", b"needle"].iter().enumerate() {
            m.scan(&mut st, chunk, i * 5, |p, e| {
                hits.push((p, e));
                true
            });
        }
        assert_eq!(hits, vec![(0, 8), (0, 16)]);
    }

    #[test]
    fn early_stop() {
        let m = Matcher::new(&["a"], false, false).unwrap();
        let mut st = m.start();
        let mut n = 0;
        assert!(!m.scan(&mut st, b"aaaa", 0, |_, _| {
            n += 1;
            n < 2
        }));
        assert_eq!(n, 2);
    }

    #[test]
    fn rejects_bad_input() {
        let empty: [&str; 0] = [];
        assert!(Matcher::new(&empty, false, false).is_err());
        assert!(Matcher::new(&[""], false, false).is_err());
    }
}
