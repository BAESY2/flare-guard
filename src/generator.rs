//! The polymorphic decoy generator (module 1).
//!
//! Given the device seed, the rotation epoch, the config and the loaded
//! packs, it decides which decoys to plant, where, under which names, and
//! renders their content. Everything is derived from the seed, so two
//! devices never share a layout, and nothing here is a fixed path or string
//! that an attacker could learn once and skip everywhere.
//!
//! The generator only *plans*; writing to disk is `deploy.rs`.

use anyhow::Result;
use rand::seq::SliceRandom;
use rand::Rng;
use rand_chacha::ChaCha20Rng;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::pack::{DecoyDef, Encoding, Newline, PackSet};
use crate::paths::{Anchors, APPDATA_ANCHORS};
use crate::safety;
use crate::seed::Seed;
use crate::template::{RenderCtx, MAX_OUTPUT};
use crate::util;

const PLACE_ATTEMPTS: u32 = 12;

/// Everything the planner needs to know about the world.
pub struct PlanEnv<'a> {
    pub seed: &'a Seed,
    pub epoch: u64,
    pub config: &'a Config,
    pub packs: &'a PackSet,
    pub anchors: &'a Anchors,
    /// Languages enabled for decoy wording.
    pub langs: Vec<String>,
    pub now: i64,
    /// Paths already used by live decoys (never reused).
    pub taken: HashSet<String>,
    /// Folders flare-guard itself created (allowed under app-data anchors).
    pub owned_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Planned {
    pub slot: String,
    pub generation: u32,
    pub canary: String,
    pub kind: String,
    pub pack: String,
    pub decoy_id: String,
    pub path: PathBuf,
    pub content: Vec<u8>,
    pub markers: Vec<String>,
    pub mtime: i64,
    pub chain: bool,
}

#[derive(Debug, Default)]
pub struct PlanReport {
    pub planned: Vec<Planned>,
    /// Human-readable notes about decoys that could not be placed.
    pub skipped: Vec<String>,
}

struct Candidate<'a> {
    pack: &'a str,
    def: &'a DecoyDef,
}

fn candidates<'a>(env: &'a PlanEnv<'a>) -> Vec<Candidate<'a>> {
    let mut out = Vec::new();
    for p in &env.packs.packs {
        for d in &p.decoys {
            if env.config.decoys.disable_kinds.iter().any(|k| k == &d.kind) {
                continue;
            }
            if d.opt_in && !env.config.decoys.enable_kinds.iter().any(|k| k == &d.kind) {
                continue;
            }
            if !d.langs.is_empty() && !d.langs.iter().any(|l| env.langs.contains(l)) {
                continue;
            }
            out.push(Candidate {
                pack: &p.meta.id,
                def: d,
            });
        }
    }
    out
}

fn weighted_index(rng: &mut ChaCha20Rng, weights: &[u32]) -> Option<usize> {
    let total: u32 = weights.iter().sum();
    if total == 0 {
        return None;
    }
    let mut roll = rng.gen_range(0..total);
    for (i, w) in weights.iter().enumerate() {
        if roll < *w {
            return Some(i);
        }
        roll -= *w;
    }
    None
}

/// Choose which decoy definitions to instantiate: one of every kind first
/// (so a small install still covers keys, wallets, notes, AI configs...),
/// then further instances by weight until the target count is reached.
fn select<'a>(env: &PlanEnv<'_>, cands: &'a [Candidate<'a>]) -> Vec<(&'a Candidate<'a>, u32)> {
    let mut rng = env.seed.rng(&format!("select/{}", env.epoch));
    let target = env.config.decoys.target_count();
    let mut by_kind: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, c) in cands.iter().enumerate() {
        by_kind.entry(c.def.kind.as_str()).or_default().push(i);
    }
    let mut used = vec![0u32; cands.len()];
    let mut chosen: Vec<(&Candidate, u32)> = Vec::new();
    loop {
        let mut kinds: Vec<&str> = by_kind.keys().copied().collect();
        kinds.shuffle(&mut rng);
        let before = chosen.len();
        for kind in kinds {
            if chosen.len() >= target {
                break;
            }
            let idxs = &by_kind[kind];
            let weights: Vec<u32> = idxs
                .iter()
                .map(|i| {
                    if used[*i] < cands[*i].def.max_per_device {
                        cands[*i].def.weight
                    } else {
                        0
                    }
                })
                .collect();
            if let Some(w) = weighted_index(&mut rng, &weights) {
                let i = idxs[w];
                chosen.push((&cands[i], used[i]));
                used[i] += 1;
            }
        }
        if chosen.len() >= target || chosen.len() == before {
            break;
        }
    }
    chosen
}

fn canary_for(seed: &Seed, epoch: u64, slot: &str, generation: u32) -> String {
    let d = seed.derive(&format!("canary/{epoch}/{slot}/{generation}"));
    let len = 10 + (d[31] % 7) as usize;
    util::hex(&d)[..len].to_string()
}

pub fn device_marker(seed: &Seed) -> String {
    util::hex(&seed.derive("device-marker"))[..8].to_string()
}

fn deepest_existing(path: &Path) -> Option<&Path> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

/// Range of modification times of the files already in `dir`, so a decoy can
/// be dated like its neighbours.
fn sibling_mtime_range(dir: &Path) -> Option<(i64, i64)> {
    let rd = fs::read_dir(dir).ok()?;
    let mut times: Vec<i64> = rd
        .flatten()
        .take(300)
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .filter_map(|m| m.modified().ok())
        .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .collect();
    if times.len() < 3 {
        return None;
    }
    times.sort_unstable();
    Some((times[0], times[times.len() - 1]))
}

struct Placed<'a> {
    cand: &'a Candidate<'a>,
    slot: String,
    generation: u32,
    path: PathBuf,
    ctx: RenderCtx<'a>,
}

/// Why a candidate location was rejected (for `--verbose` style reports).
fn try_place<'a>(
    env: &'a PlanEnv<'a>,
    cand: &'a Candidate<'a>,
    slot: &str,
    generation: u32,
    taken: &HashSet<String>,
    why: &mut Vec<String>,
) -> Result<Option<Placed<'a>>> {
    let def = cand.def;
    let anchor_names: Vec<&str> = crate::paths::ANCHOR_NAMES.to_vec();
    for attempt in 0..PLACE_ATTEMPTS {
        let rng = env
            .seed
            .rng(&format!("decoy/{}/{slot}/{generation}/{attempt}", env.epoch));
        let mut ctx = RenderCtx::new(&env.packs.library, rng, env.now);
        ctx.canary = canary_for(env.seed, env.epoch, slot, generation);
        ctx.device_marker = device_marker(env.seed);
        // A decoy written in one language keeps its puzzles and notices in
        // that language; language-neutral files may use any enabled one.
        ctx.langs = if def.langs.is_empty() {
            env.langs.clone()
        } else {
            def.langs.iter().filter(|l| env.langs.contains(l)).cloned().collect()
        };

        let Some(loc) = def.locations.choose(&mut ctx.rng) else {
            break;
        };
        let (anchor, tail) = match safety::split_location(loc, &anchor_names) {
            Ok(v) => v,
            Err(e) => {
                why.push(e);
                continue;
            }
        };
        if !env.config.decoys.anchors.iter().any(|a| a == &anchor) {
            continue;
        }
        let Some(root) = env.anchors.get(&anchor) else {
            continue;
        };
        if !root.is_dir() {
            continue;
        }
        let rel = ctx.render(&tail)?;
        if let Err(e) = safety::check_rel_dir(&rel).and_then(|_| safety::check_anchor_rel(&anchor, &rel)) {
            why.push(e);
            continue;
        }
        let mut dir = root.to_path_buf();
        let parts: Vec<&str> = rel.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
        for part in &parts {
            dir.push(part);
        }
        if APPDATA_ANCHORS.contains(&anchor.as_str()) {
            // Under app-data, only folders created by flare-guard are fair
            // game: an existing top-level folder belongs to a real program.
            let Some(first) = parts.first() else {
                why.push(format!("{loc}: decoys are not placed directly in an app-data root"));
                continue;
            };
            let top = root.join(first);
            let owned = env
                .owned_dirs
                .iter()
                .any(|d| util::norm_path(d) == util::norm_path(&top));
            if top.exists() && !owned {
                why.push(format!("{}: belongs to an installed application", top.display()));
                continue;
            }
        }
        if env
            .config
            .decoys
            .exclude_dirs
            .iter()
            .any(|x| util::norm_path(&dir).starts_with(&util::norm_path_str(x)))
        {
            continue;
        }
        if dir.exists() && !dir.is_dir() {
            continue;
        }
        if let Err(e) = safety::confine(root, &dir) {
            why.push(e);
            continue;
        }
        if let Some(existing) = deepest_existing(&dir) {
            if safety::in_project_tree(existing, root) {
                why.push(format!("{}: inside a software project", dir.display()));
                continue;
            }
        }
        let Some(name_tpl) = def.names.choose(&mut ctx.rng) else {
            break;
        };
        let name = ctx.render(name_tpl)?;
        if let Err(e) = safety::check_file_name(&name) {
            why.push(e);
            continue;
        }
        let path = dir.join(&name);
        if fs::symlink_metadata(&path).is_ok() || taken.contains(&util::norm_path(&path)) {
            continue;
        }
        return Ok(Some(Placed {
            cand,
            slot: slot.to_string(),
            generation,
            path,
            ctx,
        }));
    }
    Ok(None)
}

fn render_content(def: &DecoyDef, ctx: &mut RenderCtx<'_>) -> Result<Vec<u8>> {
    let tpl = def.content.as_deref().unwrap_or("");
    let text = ctx.render(tpl)?;
    let bytes = match def.encoding {
        Encoding::Text => {
            let crlf = match def.newline {
                Newline::Lf => false,
                Newline::Crlf => true,
                Newline::Native => cfg!(windows),
            };
            if crlf {
                text.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes()
            } else {
                text.into_bytes()
            }
        }
        Encoding::Hex => {
            let mut digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if digits.len() % 2 == 1 {
                digits.pop();
            }
            util::unhex(&digits).ok_or_else(|| anyhow::anyhow!("hex template rendered non-hex output"))?
        }
    };
    if bytes.len() > MAX_OUTPUT {
        anyhow::bail!("rendered decoy is larger than {} bytes", MAX_OUTPUT);
    }
    safety::check_content_bytes(&bytes).map_err(|e| anyhow::anyhow!(e))?;
    Ok(bytes)
}

fn finish(env: &PlanEnv<'_>, mut placed: Placed<'_>, next_clue: Option<String>) -> Result<Planned> {
    placed.ctx.next_clue = next_clue;
    let content = render_content(placed.cand.def, &mut placed.ctx)?;
    let mtime = {
        let rng = &mut placed.ctx.rng;
        let fallback = env.now - rng.gen_range(5 * 86_400..700 * 86_400) - rng.gen_range(0..86_400);
        match placed.path.parent().and_then(sibling_mtime_range) {
            Some((lo, hi)) => {
                let hi = hi.min(env.now - 3_600);
                if hi > lo {
                    rng.gen_range(lo..=hi)
                } else {
                    fallback
                }
            }
            None => fallback,
        }
    };
    let mut markers = std::mem::take(&mut placed.ctx.markers);
    markers.insert(0, placed.ctx.canary.clone());
    Ok(Planned {
        slot: placed.slot,
        generation: placed.generation,
        canary: placed.ctx.canary.clone(),
        kind: placed.cand.def.kind.clone(),
        pack: placed.cand.pack.to_string(),
        decoy_id: placed.cand.def.id.clone(),
        path: placed.path,
        content,
        markers,
        mtime,
        chain: placed.cand.def.chain,
    })
}

/// Plan a full set of decoys for the current epoch.
pub fn plan_all(env: &PlanEnv<'_>) -> Result<PlanReport> {
    let cands = candidates(env);
    let selected = select(env, &cands);
    let mut report = PlanReport::default();
    let mut taken = env.taken.clone();
    let mut placed: Vec<Placed> = Vec::new();
    for (cand, n) in selected {
        let slot = format!("{}/{}/{}", cand.pack, cand.def.id, n);
        let mut why = Vec::new();
        match try_place(env, cand, &slot, 0, &taken, &mut why)? {
            Some(p) => {
                taken.insert(util::norm_path(&p.path));
                placed.push(p);
            }
            None => {
                why.sort();
                why.dedup();
                let reason = if why.is_empty() {
                    "no usable location".to_string()
                } else {
                    why.join("; ")
                };
                report.skipped.push(format!("{slot}: {reason}"));
            }
        }
    }

    // Clue chain: every chained note points at the next one, and the last
    // points back at the first, so following the clues never terminates.
    let chain_idx: Vec<usize> = placed
        .iter()
        .enumerate()
        .filter(|(_, p)| p.cand.def.chain)
        .map(|(i, _)| i)
        .collect();
    let mut next: BTreeMap<usize, String> = BTreeMap::new();
    for (pos, i) in chain_idx.iter().enumerate() {
        let target = chain_idx[(pos + 1) % chain_idx.len()];
        next.insert(*i, env.anchors.display_relative(&placed[target].path));
    }
    // Decoys outside the chain may still point into it ("the real keys are
    // locked, see ...").
    if !chain_idx.is_empty() {
        let mut rng = env.seed.rng(&format!("chain-entry/{}", env.epoch));
        for i in 0..placed.len() {
            next.entry(i).or_insert_with(|| {
                let target = chain_idx[rng.gen_range(0..chain_idx.len())];
                env.anchors.display_relative(&placed[target].path)
            });
        }
    }

    for (i, p) in placed.into_iter().enumerate() {
        let slot = p.slot.clone();
        match finish(env, p, next.get(&i).cloned()) {
            Ok(planned) => report.planned.push(planned),
            Err(e) => report.skipped.push(format!("{slot}: {e}")),
        }
    }
    Ok(report)
}

/// Re-plan a single slot (used when a decoy was touched): same definition,
/// next generation, therefore a new name, place and content.
pub fn plan_one(env: &PlanEnv<'_>, slot: &str, generation: u32, next_clue: Option<String>) -> Result<Option<Planned>> {
    let cands = candidates(env);
    let mut parts = slot.splitn(3, '/');
    let (Some(pack), Some(id)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    let Some(cand) = cands.iter().find(|c| c.pack == pack && c.def.id == id) else {
        return Ok(None);
    };
    let mut why = Vec::new();
    match try_place(env, cand, slot, generation, &env.taken, &mut why)? {
        Some(p) => Ok(Some(finish(env, p, next_clue)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::Pack;

    pub(crate) struct Fixture {
        pub _dir: tempfile::TempDir,
        pub anchors: Anchors,
        pub packs: PackSet,
        pub config: Config,
    }

    pub(crate) fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let anchors = Anchors::sandbox(&dir.path().join("profile"));
        anchors.ensure_sandbox_dirs().unwrap();
        let (packs, _) = PackSet::new(vec![Pack::builtin().unwrap()]).unwrap();
        Fixture {
            _dir: dir,
            anchors,
            packs,
            config: Config::default(),
        }
    }

    pub(crate) fn env<'a>(f: &'a Fixture, seed: &'a Seed, epoch: u64) -> PlanEnv<'a> {
        PlanEnv {
            seed,
            epoch,
            config: &f.config,
            packs: &f.packs,
            anchors: &f.anchors,
            langs: vec!["ko".into(), "en".into()],
            now: 1_780_000_000,
            taken: HashSet::new(),
            owned_dirs: vec![],
        }
    }

    fn rel(f: &Fixture, p: &Planned) -> String {
        p.path
            .strip_prefix(f.anchors.home())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/")
    }

    #[test]
    fn same_seed_same_plan_different_seed_different_plan() {
        let f = fixture();
        let s1 = Seed::from_user_input("device-one").unwrap();
        let s2 = Seed::from_user_input("device-two").unwrap();
        let a = plan_all(&env(&f, &s1, 0)).unwrap();
        let b = plan_all(&env(&f, &s1, 0)).unwrap();
        let c = plan_all(&env(&f, &s2, 0)).unwrap();
        assert_eq!(a.planned.len(), 14, "skipped: {:?}", a.skipped);
        let key = |r: &PlanReport| {
            r.planned
                .iter()
                .map(|p| (p.path.clone(), p.content.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(key(&a), key(&b), "planning must be deterministic for a seed");
        let pa: HashSet<_> = a.planned.iter().map(|p| rel(&f, p)).collect();
        let pc: HashSet<_> = c.planned.iter().map(|p| rel(&f, p)).collect();
        assert!(
            pa.intersection(&pc).count() <= 2,
            "two devices share most decoy paths: {pa:?} vs {pc:?}"
        );
        let ca: HashSet<_> = a.planned.iter().map(|p| p.content.clone()).collect();
        let cc: HashSet<_> = c.planned.iter().map(|p| p.content.clone()).collect();
        assert_eq!(ca.intersection(&cc).count(), 0, "two devices share decoy content");
    }

    #[test]
    fn rotation_epoch_changes_everything() {
        let f = fixture();
        let s = Seed::from_user_input("device").unwrap();
        let a = plan_all(&env(&f, &s, 0)).unwrap();
        let b = plan_all(&env(&f, &s, 1)).unwrap();
        let pa: HashSet<_> = a.planned.iter().map(|p| rel(&f, p)).collect();
        let pb: HashSet<_> = b.planned.iter().map(|p| rel(&f, p)).collect();
        assert!(pa.intersection(&pb).count() <= 2);
        let canaries_a: HashSet<_> = a.planned.iter().map(|p| p.canary.clone()).collect();
        let canaries_b: HashSet<_> = b.planned.iter().map(|p| p.canary.clone()).collect();
        assert_eq!(canaries_a.intersection(&canaries_b).count(), 0);
    }

    #[test]
    fn no_path_or_long_line_is_shared_by_all_devices() {
        // "No fixed signature": across many installs there is no decoy path
        // that is always present and no long content line that always
        // appears, apart from lines dictated by the file format itself.
        let f = fixture();
        let mut path_sets: Vec<HashSet<String>> = Vec::new();
        let mut line_sets: Vec<HashSet<String>> = Vec::new();
        for i in 0..24 {
            let s = Seed::from_user_input(&format!("sig-{i}")).unwrap();
            let r = plan_all(&env(&f, &s, 0)).unwrap();
            path_sets.push(r.planned.iter().map(|p| rel(&f, p)).collect());
            let mut lines = HashSet::new();
            for p in &r.planned {
                if let Ok(text) = std::str::from_utf8(&p.content) {
                    for l in text.lines().map(str::trim).filter(|l| l.chars().count() >= 40) {
                        lines.insert(l.to_string());
                    }
                }
            }
            line_sets.push(lines);
        }
        let common_paths = path_sets.iter().skip(1).fold(path_sets[0].clone(), |acc, s| &acc & s);
        assert!(
            common_paths.is_empty(),
            "paths present on every device: {common_paths:?}"
        );
        // Lines that every genuine file of that format carries verbatim are
        // not a flare-guard signature.
        const FORMAT_LINES: &[&str] = &["\"token_uri\": \"https://oauth2.googleapis.com/token\""];
        let common_lines: HashSet<String> = line_sets
            .iter()
            .skip(1)
            .fold(line_sets[0].clone(), |acc, s| &acc & s)
            .into_iter()
            .filter(|l| !FORMAT_LINES.contains(&l.as_str()))
            .collect();
        assert!(
            common_lines.is_empty(),
            "lines present on every device: {common_lines:?}"
        );
    }

    #[test]
    fn every_planned_decoy_obeys_the_safety_rules() {
        let f = fixture();
        for i in 0..12 {
            let s = Seed::from_user_input(&format!("safe-{i}")).unwrap();
            let mut e = env(&f, &s, i);
            let mut cfg = f.config.clone();
            cfg.decoys.density = crate::config::Density::High;
            cfg.decoys.enable_kinds = vec!["wallet_app_stub".into()];
            e.config = &cfg;
            let r = plan_all(&e).unwrap();
            assert!(
                r.planned.len() >= 20,
                "only {} planned, skipped {:?}",
                r.planned.len(),
                r.skipped
            );
            let mut seen = HashSet::new();
            for p in &r.planned {
                assert!(
                    p.path.starts_with(f.anchors.home()),
                    "{} escaped the profile",
                    p.path.display()
                );
                assert!(seen.insert(p.path.clone()), "duplicate path {}", p.path.display());
                let name = util::file_name(&p.path);
                safety::check_file_name(&name).unwrap();
                safety::check_content_bytes(&p.content).unwrap();
                assert!(!p.content.is_empty());
                assert!(p.mtime < e.now);
                assert_eq!(p.markers[0], p.canary);
                if let Ok(text) = std::str::from_utf8(&p.content) {
                    assert!(
                        !text.contains("{{") && !text.contains("}}"),
                        "unrendered placeholder in {name}"
                    );
                }
            }
        }
    }

    #[test]
    fn seed_notes_never_look_like_a_plain_bip39_list() {
        let f = fixture();
        for i in 0..10 {
            let s = Seed::from_user_input(&format!("seed-{i}")).unwrap();
            let r = plan_all(&env(&f, &s, 0)).unwrap();
            for p in r.planned.iter().filter(|p| p.kind == "seed_note") {
                let text = String::from_utf8(p.content.clone()).unwrap();
                for line in text.lines() {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    let plain = words.len() >= 12
                        && words
                            .iter()
                            .all(|w| w.chars().all(|c| c.is_ascii_lowercase()) && w.len() >= 3 && w.len() <= 8);
                    assert!(!plain, "line looks like a raw mnemonic: {line}");
                }
                assert!(text.contains('.'), "voynich block missing");
            }
        }
    }

    #[test]
    fn clue_chain_is_a_cycle_over_chained_decoys() {
        let f = fixture();
        let s = Seed::from_user_input("chain").unwrap();
        let mut cfg = f.config.clone();
        cfg.decoys.density = crate::config::Density::High;
        let mut e = env(&f, &s, 0);
        e.config = &cfg;
        let r = plan_all(&e).unwrap();
        let chained: Vec<&Planned> = r.planned.iter().filter(|p| p.chain).collect();
        assert!(chained.len() >= 3);
        // every chained note that shows a next-clue path points at another chained decoy
        let shown: Vec<String> = chained.iter().map(|p| f.anchors.display_relative(&p.path)).collect();
        let mut pointed = 0;
        for p in &chained {
            let text = String::from_utf8_lossy(&p.content).replace("\\\\", "\\");
            if shown.iter().any(|s| text.contains(s.as_str())) {
                pointed += 1;
            }
        }
        assert!(pointed >= 1, "no chained note points to another decoy");
    }

    #[test]
    fn config_controls_kinds_languages_anchors_and_count() {
        let f = fixture();
        let s = Seed::from_user_input("cfg").unwrap();
        let mut cfg = f.config.clone();
        cfg.decoys.disable_kinds = vec!["ssh_key".into(), "wallet_dat".into()];
        cfg.decoys.count = 6;
        cfg.decoys.anchors = vec!["documents".into()];
        let mut e = env(&f, &s, 0);
        e.config = &cfg;
        e.langs = vec!["en".into()];
        let r = plan_all(&e).unwrap();
        assert!(r.planned.len() <= 6 && r.planned.len() >= 4, "{:?}", r.skipped);
        let docs = f.anchors.get("documents").unwrap();
        for p in &r.planned {
            assert!(p.kind != "ssh_key" && p.kind != "wallet_dat");
            assert!(p.path.starts_with(docs), "{} not under documents", p.path.display());
            assert!(
                !p.decoy_id.ends_with("-ko"),
                "korean decoy planted with languages = [en]"
            );
            assert_ne!(p.kind, "wallet_app_stub", "opt-in kind planted without opt-in");
        }
    }

    #[test]
    fn existing_files_project_trees_and_app_folders_are_left_alone() {
        let f = fixture();
        let home = f.anchors.home().to_path_buf();
        // A real project in Documents and a real app folder in AppData.
        let proj = f.anchors.get("documents").unwrap().join("projects").join("api-server");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("package.json"), "{}").unwrap();
        let exodus = f.anchors.get("appdata").unwrap().join("Exodus");
        fs::create_dir_all(&exodus).unwrap();
        fs::write(home.join("passwords.txt"), "mine").unwrap();

        let mut cfg = f.config.clone();
        cfg.decoys.count = 40;
        cfg.decoys.enable_kinds = vec!["wallet_app_stub".into()];
        cfg.decoys.exclude_dirs = vec![f.anchors.get("desktop").unwrap().to_string_lossy().into_owned()];
        for i in 0..8 {
            let s = Seed::from_user_input(&format!("respect-{i}")).unwrap();
            let mut e = env(&f, &s, 0);
            e.config = &cfg;
            let r = plan_all(&e).unwrap();
            for p in &r.planned {
                assert!(
                    !p.path.starts_with(&proj),
                    "decoy inside a project: {}",
                    p.path.display()
                );
                assert!(
                    !p.path.starts_with(&exodus),
                    "decoy inside an installed app folder: {}",
                    p.path.display()
                );
                assert!(
                    !p.path.starts_with(f.anchors.get("desktop").unwrap()),
                    "decoy in excluded dir"
                );
                assert!(!p.path.exists(), "planned over an existing file: {}", p.path.display());
            }
        }
    }

    #[test]
    fn plan_one_moves_a_touched_decoy() {
        let f = fixture();
        let s = Seed::from_user_input("touch").unwrap();
        let e = env(&f, &s, 0);
        let r = plan_all(&e).unwrap();
        let first = &r.planned[0];
        let again = plan_one(&e, &first.slot, 1, None).unwrap().unwrap();
        assert_eq!(again.slot, first.slot);
        assert_eq!(again.generation, 1);
        assert_ne!(again.canary, first.canary);
        assert_ne!(again.content, first.content);
        assert!(plan_one(&e, "nope/none/0", 1, None).unwrap().is_none());
    }

    #[test]
    fn binary_decoys_decode_and_keep_their_header() {
        let f = fixture();
        let mut found = false;
        for i in 0..20 {
            let s = Seed::from_user_input(&format!("bin-{i}")).unwrap();
            let r = plan_all(&env(&f, &s, 0)).unwrap();
            for p in r.planned.iter().filter(|p| p.kind == "wallet_dat") {
                found = true;
                assert!(p.content.len() >= 8 * 1024);
                assert_eq!(&p.content[12..16], &[0x62, 0x31, 0x05, 0x00], "Berkeley DB btree magic");
            }
        }
        assert!(found);
    }
}
