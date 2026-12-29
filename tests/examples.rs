//! The files shipped as examples and documentation must actually work.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use flare_guard::config::Config;
use flare_guard::generator::{plan_all, PlanEnv};
use flare_guard::pack::{Level, Pack, PackSet};
use flare_guard::paths::Anchors;
use flare_guard::safety;
use flare_guard::seed::Seed;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn example_configs_parse_and_validate() {
    let dir = repo().join("examples/config");
    let mut seen = 0;
    for e in fs::read_dir(&dir).unwrap().flatten() {
        let text = fs::read_to_string(e.path()).unwrap();
        Config::from_toml(&text).unwrap_or_else(|err| panic!("{}: {err:#}", e.path().display()));
        seen += 1;
    }
    assert!(seen >= 2);
}

#[test]
fn builtin_pack_in_the_repo_is_the_one_compiled_in() {
    let on_disk = fs::read_to_string(repo().join("packs/builtin/pack.toml")).unwrap();
    assert_eq!(
        on_disk.replace("\r\n", "\n"),
        flare_guard::pack::BUILTIN_PACK_TOML.replace("\r\n", "\n")
    );
}

#[test]
fn example_packs_pass_validation_and_plant_safely() {
    let examples = repo().join("packs/examples");
    let mut packs = vec![Pack::builtin().unwrap()];
    let mut ids = Vec::new();
    for e in fs::read_dir(&examples).unwrap().flatten() {
        if e.path().join("pack.toml").is_file() {
            let p = Pack::load_dir(&e.path()).unwrap();
            ids.push(p.meta.id.clone());
            packs.push(p);
        }
    }
    assert!(ids.len() >= 2, "expected at least two example packs, found {ids:?}");
    let (set, issues) = PackSet::new(packs).expect("example packs must validate");
    assert!(issues.iter().all(|i| i.level != Level::Error));

    let tmp = tempfile::tempdir().unwrap();
    let anchors = Anchors::sandbox(&tmp.path().join("profile"));
    anchors.ensure_sandbox_dirs().unwrap();
    let mut cfg = Config::default();
    cfg.decoys.count = 64;
    let mut planted_from: HashSet<String> = HashSet::new();
    for i in 0..8 {
        let seed = Seed::from_user_input(&format!("examples-{i}")).unwrap();
        let env = PlanEnv {
            seed: &seed,
            epoch: 0,
            config: &cfg,
            packs: &set,
            anchors: &anchors,
            langs: vec!["ko".into(), "en".into()],
            now: 1_790_000_000,
            taken: HashSet::new(),
            owned_dirs: vec![],
        };
        let plan = plan_all(&env).unwrap();
        assert!(plan.skipped.is_empty(), "skipped: {:?}", plan.skipped);
        for p in &plan.planned {
            planted_from.insert(p.pack.clone());
            assert!(p.path.starts_with(anchors.home()));
            safety::check_file_name(&p.path.file_name().unwrap().to_string_lossy()).unwrap();
            safety::check_content_bytes(&p.content).unwrap();
            if let Ok(text) = std::str::from_utf8(&p.content) {
                assert!(!text.contains("{{"), "unrendered placeholder in {}", p.path.display());
            }
        }
    }
    for id in &ids {
        assert!(planted_from.contains(id), "example pack {id} never produced a decoy");
    }
}

#[test]
fn documentation_mentions_every_template_function_filter_and_fake_kind() {
    let en = fs::read_to_string(repo().join("docs/customize.md")).unwrap();
    let ko = fs::read_to_string(repo().join("docs/customize.ko.md")).unwrap();
    for (name, doc) in [("customize.md", &en), ("customize.ko.md", &ko)] {
        for f in flare_guard::template::FUNCTIONS {
            assert!(
                doc.contains(&format!("`{{{{{f}")),
                "{name} does not document the template function {f}"
            );
        }
        for f in flare_guard::template::FILTERS {
            assert!(
                doc.contains(&format!("`{f}")),
                "{name} does not document the filter {f}"
            );
        }
        for k in flare_guard::fake::KINDS {
            assert!(doc.contains(k), "{name} does not list the fake kind {k}");
        }
        for r in flare_guard::detect::BUILTIN_RULES {
            assert!(doc.contains(r), "{name} does not mention the rule {r}");
        }
    }
}
