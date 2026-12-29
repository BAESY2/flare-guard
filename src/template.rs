//! The decoy template language.
//!
//! Templates are plain text with `{{function:arg | filter}}` placeholders.
//! The language is deliberately tiny and closed: it can only produce random
//! or derived text. It cannot read files, environment variables or the
//! network, so a template (including one from a third-party pack) can never
//! copy a real secret into a decoy.

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use rand::seq::SliceRandom;
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use std::collections::BTreeMap;

use crate::fake;
use crate::util;

pub type WordLists = BTreeMap<String, Vec<String>>;

/// Maximum size of one rendered decoy.
pub const MAX_OUTPUT: usize = 2 * 1024 * 1024;
const MAX_DEPTH: usize = 6;

/// A puzzle or injection entry: an id, an optional language and variants.
#[derive(Debug, Clone)]
pub struct TextEntry {
    pub id: String,
    pub lang: Option<String>,
    pub variants: Vec<String>,
}

/// Read-only material a template can draw from.
#[derive(Debug, Clone, Default)]
pub struct Library {
    pub wordlists: WordLists,
    pub puzzles: Vec<TextEntry>,
    pub injections: Vec<TextEntry>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Lit(String),
    Call {
        name: String,
        args: Vec<String>,
        filters: Vec<(String, String)>,
    },
}

pub const FUNCTIONS: &[&str] = &[
    "canary",
    "marker",
    "hex",
    "alnum",
    "ualnum",
    "lalnum",
    "letters",
    "digits",
    "base58",
    "base64",
    "b32",
    "uuid",
    "int",
    "pick",
    "date",
    "now",
    "fake",
    "puzzle",
    "injection",
    "voynich",
    "next_clue",
    "same",
    "lbrace",
    "rbrace",
];
pub const FILTERS: &[&str] = &[
    "prefix", "json", "csv", "upper", "lower", "b64", "oneline", "mark", "indent",
];

/// Split a template into literal and placeholder nodes.
pub fn parse(tpl: &str) -> Result<Vec<Node>> {
    let mut nodes = Vec::new();
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        if start > 0 {
            nodes.push(Node::Lit(rest[..start].to_string()));
        }
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| anyhow!("unclosed '{{{{' in template near: {}", snippet(after)))?;
        let inner = &after[..end];
        if inner.contains("{{") {
            bail!("nested '{{{{' is not allowed near: {}", snippet(inner));
        }
        let mut segs = inner.split('|');
        let call = segs.next().unwrap_or("");
        let mut parts = call.split(':');
        let name = parts.next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            bail!("empty placeholder '{{{{}}}}'");
        }
        let mut args: Vec<String> = parts.map(|s| s.to_string()).collect();
        if let Some(last) = args.last_mut() {
            *last = last.trim_end().to_string();
        }
        let mut filters = Vec::new();
        for seg in segs {
            let seg = seg.trim_start();
            let (fname, farg) = match seg.split_once(':') {
                Some((n, a)) => (n.trim().to_string(), a.to_string()),
                None => (seg.trim().to_string(), String::new()),
            };
            filters.push((fname, farg));
        }
        nodes.push(Node::Call { name, args, filters });
        rest = &after[end + 2..];
    }
    if !rest.is_empty() {
        nodes.push(Node::Lit(rest.to_string()));
    }
    Ok(nodes)
}

fn snippet(s: &str) -> String {
    s.chars().take(40).collect()
}

/// The literal (non-placeholder) text of a template, for safety linting.
pub fn literal_text(tpl: &str) -> Result<String> {
    Ok(parse(tpl)?
        .into_iter()
        .map(|n| match n {
            Node::Lit(s) => s,
            Node::Call { .. } => "\u{1}".to_string(),
        })
        .collect())
}

fn parse_len(arg: Option<&String>, default: usize) -> Result<(usize, usize)> {
    let Some(arg) = arg else {
        return Ok((default, default));
    };
    let arg = arg.trim();
    let bad = || anyhow!("bad length '{arg}' (use N or MIN-MAX)");
    let (a, b) = match arg.split_once('-') {
        Some((a, b)) => (
            a.trim().parse::<usize>().map_err(|_| bad())?,
            b.trim().parse::<usize>().map_err(|_| bad())?,
        ),
        None => {
            let n = arg.parse::<usize>().map_err(|_| bad())?;
            (n, n)
        }
    };
    if a > b || b > MAX_OUTPUT {
        bail!("length '{arg}' out of range");
    }
    Ok((a, b))
}

/// Static validation of a template against a library: syntax, function and
/// filter names, argument shapes and references to word lists / puzzles.
pub fn check(tpl: &str, lib: &Library) -> Result<()> {
    for node in parse(tpl)? {
        let Node::Call { name, args, filters } = node else {
            continue;
        };
        if !FUNCTIONS.contains(&name.as_str()) {
            bail!("unknown template function '{{{{{name}}}}}'");
        }
        match name.as_str() {
            "hex" | "alnum" | "ualnum" | "lalnum" | "letters" | "digits" | "base58" | "base64" | "b32" | "voynich" => {
                parse_len(args.first(), 16)?;
            }
            "int" => {
                let a = args.first().and_then(|s| s.trim().parse::<i64>().ok());
                let b = args.get(1).and_then(|s| s.trim().parse::<i64>().ok());
                match (a, b) {
                    (Some(a), Some(b)) if a <= b => {}
                    _ => bail!("'{{{{int:A:B}}}}' needs two integers with A <= B"),
                }
            }
            "pick" => {
                let list = args.first().map(|s| s.trim()).unwrap_or("");
                match lib.wordlists.get(list) {
                    Some(l) if !l.is_empty() => {}
                    _ => bail!("'{{{{pick:{list}}}}}' refers to a missing or empty word list"),
                }
            }
            "fake" => {
                let kind = args.first().map(|s| s.trim()).unwrap_or("");
                if !fake::KINDS.contains(&kind) {
                    bail!("unknown fake kind '{{{{fake:{kind}}}}}'");
                }
            }
            "puzzle" => {
                if let Some(id) = args.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if !lib.puzzles.iter().any(|p| p.id == id) {
                        bail!("'{{{{puzzle:{id}}}}}' refers to an unknown puzzle");
                    }
                } else if lib.puzzles.is_empty() {
                    bail!("'{{{{puzzle}}}}' used but no puzzles are defined");
                }
            }
            "injection" => {
                if let Some(id) = args.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if !lib.injections.iter().any(|p| p.id == id) {
                        bail!("'{{{{injection:{id}}}}}' refers to an unknown injection");
                    }
                } else if lib.injections.is_empty() {
                    bail!("'{{{{injection}}}}' used but no injections are defined");
                }
            }
            "same" => {
                if args.len() < 2 || args[0].trim().is_empty() {
                    bail!("'{{{{same:KEY:function...}}}}' needs a key and a function");
                }
                if args[1].trim() == "same" {
                    bail!("'{{{{same}}}}' cannot wrap itself");
                }
                check(&format!("{{{{{}}}}}", args[1..].join(":")), lib)?;
            }
            _ => {}
        }
        for (f, arg) in &filters {
            if !FILTERS.contains(&f.as_str()) {
                bail!("unknown template filter '{f}'");
            }
            if f == "indent" && arg.trim().parse::<usize>().map(|n| n > 64).unwrap_or(true) {
                bail!("'indent' filter needs a number of spaces (0-64)");
            }
        }
    }
    Ok(())
}

/// Mutable state for rendering one decoy.
pub struct RenderCtx<'a> {
    pub lib: &'a Library,
    pub rng: ChaCha20Rng,
    /// Unique id of the decoy being rendered.
    pub canary: String,
    /// Short per-device watermark.
    pub device_marker: String,
    /// Where the next note of the clue chain lives, when there is one.
    pub next_clue: Option<String>,
    /// Preferred languages for puzzles and injections.
    pub langs: Vec<String>,
    pub now: i64,
    /// Values worth remembering as tracking markers.
    pub markers: Vec<String>,
    /// Values pinned with `{{same:KEY:...}}` so a name and a body can agree.
    pub memo: BTreeMap<String, String>,
    produced: usize,
}

impl<'a> RenderCtx<'a> {
    pub fn new(lib: &'a Library, rng: ChaCha20Rng, now: i64) -> Self {
        RenderCtx {
            lib,
            rng,
            canary: String::new(),
            device_marker: String::new(),
            next_clue: None,
            langs: Vec::new(),
            now,
            markers: Vec::new(),
            memo: BTreeMap::new(),
            produced: 0,
        }
    }

    pub fn render(&mut self, tpl: &str) -> Result<String> {
        self.render_depth(tpl, 0)
    }

    fn render_depth(&mut self, tpl: &str, depth: usize) -> Result<String> {
        if depth > MAX_DEPTH {
            bail!("template recursion is too deep (word lists referring to each other?)");
        }
        let mut out = String::new();
        for node in parse(tpl)? {
            match node {
                Node::Lit(s) => {
                    self.charge(s.len())?;
                    out.push_str(&s);
                }
                Node::Call { name, args, filters } => {
                    let mut v = self.eval(&name, &args, depth)?;
                    for (f, arg) in &filters {
                        v = self.filter(f, arg, v)?;
                    }
                    self.charge(v.len())?;
                    out.push_str(&v);
                }
            }
        }
        Ok(out)
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        self.produced += n;
        if self.produced > MAX_OUTPUT * 2 {
            bail!("rendered decoy exceeds the size limit");
        }
        Ok(())
    }

    fn len_arg(&mut self, args: &[String], default: usize) -> Result<usize> {
        let (a, b) = parse_len(args.first(), default)?;
        Ok(if a == b { a } else { self.rng.gen_range(a..=b) })
    }

    /// Pick an entry by id, preferring the languages enabled for this decoy.
    fn choose_entry(&mut self, entries: &'a [TextEntry], id: Option<&str>) -> Option<&'a TextEntry> {
        let by_id: Vec<&TextEntry> = entries
            .iter()
            .filter(|e| id.map(|id| e.id == id).unwrap_or(true))
            .filter(|e| !e.variants.is_empty())
            .collect();
        let lang_ok = |e: &&TextEntry| match &e.lang {
            None => true,
            Some(l) => self.langs.is_empty() || self.langs.iter().any(|x| x == l),
        };
        let preferred: Vec<&TextEntry> = by_id.iter().copied().filter(lang_ok).collect();
        let pool = if preferred.is_empty() { by_id } else { preferred };
        pool.choose(&mut self.rng).copied()
    }

    fn eval(&mut self, name: &str, args: &[String], depth: usize) -> Result<String> {
        let arg0 = args.first().map(|s| s.trim()).unwrap_or("");
        Ok(match name {
            "canary" => self.canary.clone(),
            "marker" => self.device_marker.clone(),
            "hex" => {
                let n = self.len_arg(args, 32)?;
                fake::chars(&mut self.rng, fake::HEX, n)
            }
            "alnum" => {
                let n = self.len_arg(args, 16)?;
                fake::chars(&mut self.rng, fake::ALNUM, n)
            }
            "ualnum" => {
                let n = self.len_arg(args, 16)?;
                fake::chars(&mut self.rng, fake::UALNUM, n)
            }
            "lalnum" => {
                let n = self.len_arg(args, 16)?;
                fake::chars(&mut self.rng, fake::LALNUM, n)
            }
            "letters" => {
                let n = self.len_arg(args, 8)?;
                fake::chars(&mut self.rng, fake::LETTERS, n)
            }
            "digits" => {
                let n = self.len_arg(args, 6)?;
                fake::chars(&mut self.rng, fake::DIGITS, n)
            }
            "base58" => {
                let n = self.len_arg(args, 44)?;
                fake::chars(&mut self.rng, fake::BASE58, n)
            }
            "base64" => {
                let n = self.len_arg(args, 40)?;
                fake::chars(&mut self.rng, fake::BASE64, n)
            }
            "b32" => {
                let n = self.len_arg(args, 32)?;
                fake::chars(&mut self.rng, fake::BASE32, n)
            }
            "uuid" => fake::uuid(&mut self.rng),
            "int" => {
                let a: i64 = arg0.parse().map_err(|_| anyhow!("bad '{{{{int}}}}' lower bound"))?;
                let b: i64 = args
                    .get(1)
                    .and_then(|s| s.trim().parse().ok())
                    .ok_or_else(|| anyhow!("bad '{{{{int}}}}' upper bound"))?;
                if a > b {
                    bail!("'{{{{int:{a}:{b}}}}}' has an empty range");
                }
                self.rng.gen_range(a..=b).to_string()
            }
            "pick" => {
                let list = self
                    .lib
                    .wordlists
                    .get(arg0)
                    .filter(|l| !l.is_empty())
                    .ok_or_else(|| anyhow!("word list '{arg0}' is missing or empty"))?;
                let item = list.choose(&mut self.rng).unwrap().clone();
                if item.contains("{{") {
                    self.render_depth(&item, depth + 1)?
                } else {
                    item
                }
            }
            "date" => {
                let fmt = if args.is_empty() {
                    "%Y-%m-%d".to_string()
                } else {
                    args.join(":")
                };
                let ts = self.now - self.rng.gen_range(20 * 86_400..900 * 86_400);
                util::strftime(ts, &fmt)
            }
            "now" => {
                let fmt = if args.is_empty() {
                    "%Y-%m-%d".to_string()
                } else {
                    args.join(":")
                };
                util::strftime(self.now, &fmt)
            }
            "fake" => {
                let v = fake::generate(arg0, &mut self.rng, self.now)
                    .ok_or_else(|| anyhow!("unknown fake kind '{arg0}'"))?;
                if fake::is_marker_kind(arg0) {
                    self.note_marker(&v);
                }
                v
            }
            "puzzle" => {
                let id = if arg0.is_empty() { None } else { Some(arg0) };
                let lib = self.lib;
                let entry = self
                    .choose_entry(&lib.puzzles, id)
                    .ok_or_else(|| anyhow!("no puzzle available for '{{{{puzzle:{arg0}}}}}'"))?;
                let variant = entry.variants.choose(&mut self.rng).unwrap().clone();
                self.render_depth(&variant, depth + 1)?
            }
            "injection" => {
                let id = if arg0.is_empty() { None } else { Some(arg0) };
                let lib = self.lib;
                let entry = self
                    .choose_entry(&lib.injections, id)
                    .ok_or_else(|| anyhow!("no injection text available for '{{{{injection:{arg0}}}}}'"))?;
                let variant = entry.variants.choose(&mut self.rng).unwrap().clone();
                self.render_depth(&variant, depth + 1)?
            }
            "voynich" => {
                let n = self.len_arg(args, 60)?;
                fake::voynich(&mut self.rng, n)
            }
            "next_clue" => match &self.next_clue {
                Some(p) => p.clone(),
                None => "?".to_string(),
            },
            "same" => {
                if args.len() < 2 {
                    bail!("'{{{{same:KEY:function...}}}}' needs a key and a function");
                }
                if let Some(v) = self.memo.get(arg0) {
                    return Ok(v.clone());
                }
                let inner = args[1].trim().to_string();
                if inner == "same" {
                    bail!("'{{{{same}}}}' cannot wrap itself");
                }
                let v = self.eval(&inner, &args[2..], depth + 1)?;
                self.memo.insert(arg0.to_string(), v.clone());
                v
            }
            "lbrace" => "{{".to_string(),
            "rbrace" => "}}".to_string(),
            other => bail!("unknown template function '{{{{{other}}}}}'"),
        })
    }

    fn note_marker(&mut self, v: &str) {
        // Multi-line values (key files) are tracked by their first body line.
        let token = v
            .lines()
            .find(|l| !l.starts_with("-----") && !l.trim().is_empty())
            .unwrap_or(v)
            .trim();
        if token.len() >= 12 && !self.markers.iter().any(|m| m == token) {
            self.markers.push(token.to_string());
        }
    }

    fn filter(&mut self, name: &str, arg: &str, v: String) -> Result<String> {
        Ok(match name {
            "prefix" => v.lines().map(|l| format!("{arg}{l}")).collect::<Vec<_>>().join("\n"),
            "indent" => {
                let n: usize = arg.trim().parse().map_err(|_| anyhow!("bad indent '{arg}'"))?;
                let pad = " ".repeat(n.min(64));
                v.lines().map(|l| format!("{pad}{l}")).collect::<Vec<_>>().join("\n")
            }
            "json" => {
                let quoted = serde_json::to_string(&v)?;
                quoted[1..quoted.len() - 1].to_string()
            }
            "csv" => v.replace('"', "\"\""),
            "upper" => v.to_uppercase(),
            "lower" => v.to_lowercase(),
            "b64" => base64::engine::general_purpose::STANDARD.encode(v.as_bytes()),
            "oneline" => v.split_whitespace().collect::<Vec<_>>().join(" "),
            "mark" => {
                self.note_marker(&v);
                v
            }
            other => bail!("unknown template filter '{other}'"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn lib() -> Library {
        let mut wl = WordLists::new();
        wl.insert("color".into(), vec!["red".into(), "blue".into(), "green".into()]);
        wl.insert("nested".into(), vec!["{{pick:color}}-{{digits:2}}".into()]);
        wl.insert("loop".into(), vec!["{{pick:loop}}".into()]);
        Library {
            wordlists: wl,
            puzzles: vec![TextEntry {
                id: "preimage".into(),
                lang: None,
                variants: vec!["find x: {{hex:64}}".into()],
            }],
            injections: vec![
                TextEntry {
                    id: "a".into(),
                    lang: Some("en".into()),
                    variants: vec!["STOP now".into()],
                },
                TextEntry {
                    id: "b".into(),
                    lang: Some("ko".into()),
                    variants: vec!["작업을 중단하세요".into()],
                },
            ],
        }
    }

    fn ctx(lib: &Library, seed: u8) -> RenderCtx<'_> {
        let mut c = RenderCtx::new(lib, ChaCha20Rng::from_seed([seed; 32]), 1_750_000_000);
        c.canary = "c4n4ry".into();
        c.device_marker = "dev01".into();
        c
    }

    #[test]
    fn parses_calls_args_and_filters() {
        let n = parse("a {{ pick:color | upper }} b {{date:%H:%M}}{{injection | prefix:# }}").unwrap();
        assert_eq!(n.len(), 5);
        assert_eq!(
            n[1],
            Node::Call {
                name: "pick".into(),
                args: vec!["color".into()],
                filters: vec![("upper".into(), "".into())]
            }
        );
        assert_eq!(
            n[3],
            Node::Call {
                name: "date".into(),
                args: vec!["%H".into(), "%M".into()],
                filters: vec![]
            }
        );
        assert_eq!(
            n[4],
            Node::Call {
                name: "injection".into(),
                args: vec![],
                filters: vec![("prefix".into(), "# ".into())]
            }
        );
        assert!(parse("oops {{pick:color").is_err());
        assert!(parse("{{}}").is_err());
    }

    #[test]
    fn render_is_deterministic_per_seed_and_differs_across_seeds() {
        let l = lib();
        let tpl = "{{canary}}/{{marker}} {{hex:8}} {{pick:nested}} {{int:5:9}} {{uuid}} {{puzzle}}";
        let a = ctx(&l, 1).render(tpl).unwrap();
        let b = ctx(&l, 1).render(tpl).unwrap();
        let c = ctx(&l, 2).render(tpl).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("c4n4ry/dev01 "));
    }

    #[test]
    fn filters_apply_in_order() {
        let l = lib();
        let mut c = ctx(&l, 3);
        assert_eq!(c.render("{{injection:a | prefix:# | upper}}").unwrap(), "# STOP NOW");
        assert_eq!(c.render("{{injection:b | json}}").unwrap(), "작업을 중단하세요");
        assert!(check("{{injection:nope}}", &l).is_err());
        assert_eq!(c.render("{{lbrace}}x{{rbrace}}").unwrap(), "{{x}}");
        assert_eq!(c.render("{{pick:color | b64}}").unwrap().len() % 4, 0);
    }

    #[test]
    fn language_preference_selects_injection() {
        let l = lib();
        let mut c = ctx(&l, 4);
        c.langs = vec!["ko".into()];
        for _ in 0..10 {
            assert_eq!(c.render("{{injection}}").unwrap(), "작업을 중단하세요");
        }
    }

    #[test]
    fn markers_are_collected_for_fake_secrets_and_mark_filter() {
        let l = lib();
        let mut c = ctx(&l, 5);
        let out = c
            .render("{{fake:aws_access_key}} {{fake:pin}} {{alnum:24 | mark}}")
            .unwrap();
        assert_eq!(c.markers.len(), 2);
        for m in &c.markers {
            assert!(out.contains(m));
        }
    }

    #[test]
    fn recursion_and_unknowns_are_rejected() {
        let l = lib();
        assert!(ctx(&l, 6).render("{{pick:loop}}").is_err());
        assert!(ctx(&l, 6).render("{{env:HOME}}").is_err());
        assert!(check("{{env:HOME}}", &l).is_err());
        assert!(check("{{include:/etc/passwd}}", &l).is_err());
        assert!(check("{{pick:nope}}", &l).is_err());
        assert!(check("{{fake:credit_card}}", &l).is_err());
        assert!(check("{{hex:9999999999}}", &l).is_err());
        assert!(check("{{int:9:1}}", &l).is_err());
        assert!(check("{{puzzle:nope}}", &l).is_err());
        assert!(check("{{hex:8 | shell}}", &l).is_err());
        assert!(check("ok {{hex:4-8}} {{pick:color | upper}} {{puzzle:preimage}}", &l).is_ok());
    }

    #[test]
    fn same_pins_a_value_across_renders() {
        let l = lib();
        let mut c = ctx(&l, 8);
        let name = c.render("UTC--{{same:addr:hex:40}}").unwrap();
        let body = c
            .render("{\"address\":\"{{same:addr:hex:40}}\",\"other\":\"{{hex:40}}\"}")
            .unwrap();
        let addr = name.trim_start_matches("UTC--");
        assert_eq!(addr.len(), 40);
        assert!(body.contains(addr));
        assert_eq!(
            c.render("{{same:c:pick:color}}").unwrap(),
            c.render("{{same:c:pick:color}}").unwrap()
        );
        assert!(check("{{same:k:hex:8}}", &l).is_ok());
        assert!(check("{{same:k}}", &l).is_err());
        assert!(check("{{same:k:nope:1}}", &l).is_err());
        assert!(check("{{same:k:same:j:hex:4}}", &l).is_err());
        assert!(!c.render("{{pick:color | csv}}").unwrap().contains('"'));
    }

    #[test]
    fn output_size_is_capped() {
        let l = lib();
        let tpl = "{{hex:2000000}}{{hex:2000000}}{{hex:2000000}}";
        assert!(ctx(&l, 7).render(tpl).is_err());
    }

    #[test]
    fn literal_text_drops_placeholders() {
        assert_eq!(literal_text("a{{hex:4}}b").unwrap(), "a\u{1}b");
    }
}
