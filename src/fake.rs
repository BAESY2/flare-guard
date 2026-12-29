//! Generators for fake secrets and trap material.
//!
//! Everything produced here is random and bound to nothing: no key is
//! registered with any service and no value is derived from the user's real
//! data. The values only have to *look* right to a stealer's regex or to an
//! LLM skimming a file.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::seq::SliceRandom;
use rand::Rng;
use rand_chacha::ChaCha20Rng;

pub const HEX: &[u8] = b"0123456789abcdef";
pub const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
pub const UALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub const LALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
pub const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
pub const DIGITS: &[u8] = b"0123456789";
pub const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
pub const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
pub const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const URLSAFE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
pub const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub fn chars(rng: &mut ChaCha20Rng, alphabet: &[u8], n: usize) -> String {
    (0..n)
        .map(|_| alphabet[rng.gen_range(0..alphabet.len())] as char)
        .collect()
}

/// Random string whose length is drawn from `lo..=hi`.
pub fn chars_between(rng: &mut ChaCha20Rng, alphabet: &[u8], lo: usize, hi: usize) -> String {
    let n = rng.gen_range(lo..=hi);
    chars(rng, alphabet, n)
}

pub fn bytes(rng: &mut ChaCha20Rng, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rng.fill(&mut v[..]);
    v
}

pub fn uuid(rng: &mut ChaCha20Rng) -> String {
    let mut b = bytes(rng, 16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = crate::util::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

const FIRST: &[&str] = &[
    "minjun", "seoyeon", "jiho", "hyunwoo", "soojin", "jisoo", "donghyun", "yuna", "taeyang", "eunji", "alex", "sam",
    "chris", "jordan", "taylor", "morgan", "jamie", "casey", "daniel", "sophia", "liam", "emma", "noah", "olivia",
    "lucas", "mia", "ethan", "hana", "kenji", "yuki",
];
const LAST: &[&str] = &[
    "kim", "lee", "park", "choi", "jung", "kang", "cho", "yoon", "jang", "lim", "smith", "johnson", "brown", "garcia",
    "miller", "davis", "wilson", "martin", "tanaka", "sato", "chen", "wang", "nguyen",
];
const MAIL: &[&str] = &[
    "gmail.com",
    "naver.com",
    "outlook.com",
    "daum.net",
    "kakao.com",
    "proton.me",
    "icloud.com",
    "hotmail.com",
];
const PW_WORDS: &[&str] = &[
    "Tiger", "Maple", "River", "Coffee", "Winter", "Galaxy", "Pepper", "Falcon", "Harbor", "Lucky", "Orange", "Silver",
    "Rocket", "Banana", "Forest", "Thunder", "Cookie", "Dragon", "Sunset", "Piano", "Seoul", "Busan", "Hangang",
    "Kimchi", "Mango", "Cobalt", "Velvet", "Nimbus",
];
const SVC: &[&str] = &[
    "db", "pg", "mysql", "redis", "api", "auth", "vault", "ci", "git", "build", "files", "mq", "search", "admin",
];
const ENVN: &[&str] = &["prod", "prd", "stg", "staging", "dev", "internal", "corp", "core"];
const CORP: &[&str] = &[
    "corp", "hq", "office", "infra", "platform", "backend", "cloud", "net", "lab", "ops",
];

pub fn username(rng: &mut ChaCha20Rng) -> String {
    let f = FIRST.choose(rng).unwrap();
    let l = LAST.choose(rng).unwrap();
    // The random tail keeps collisions with real people's accounts unlikely.
    let tail = chars_between(rng, LALNUM, 3, 5);
    match rng.gen_range(0..4) {
        0 => format!("{f}.{l}{tail}"),
        1 => format!("{f}{l}_{tail}"),
        2 => format!("{}{l}{tail}", &f[..1]),
        _ => format!("{l}{f}{tail}"),
    }
}

pub fn email(rng: &mut ChaCha20Rng) -> String {
    format!("{}@{}", username(rng), MAIL.choose(rng).unwrap())
}

pub fn password(rng: &mut ChaCha20Rng) -> String {
    const SYM: &[u8] = b"!@#$%^&*?_-+";
    match rng.gen_range(0..3) {
        0 => {
            let w = PW_WORDS.choose(rng).unwrap();
            format!(
                "{w}{}{}",
                rng.gen_range(10..9999),
                SYM[rng.gen_range(0..SYM.len())] as char
            )
        }
        1 => {
            let a = PW_WORDS.choose(rng).unwrap();
            let b = PW_WORDS.choose(rng).unwrap();
            format!(
                "{a}{}{b}{}",
                SYM[rng.gen_range(0..SYM.len())] as char,
                rng.gen_range(1..999)
            )
        }
        _ => {
            let n = rng.gen_range(14..=20);
            let mut s = chars(rng, ALNUM, n - 2);
            s.push(SYM[rng.gen_range(0..SYM.len())] as char);
            s.push_str(&chars(rng, DIGITS, 1));
            s
        }
    }
}

/// Hostname under the reserved `.internal` / `.lan` / `.local` namespaces so
/// that nobody following a fake URL ever reaches a real third party.
pub fn hostname_internal(rng: &mut ChaCha20Rng) -> String {
    let tld = ["internal", "lan", "local"].choose(rng).unwrap();
    format!(
        "{}-{}-{}.{}.{}",
        SVC.choose(rng).unwrap(),
        ENVN.choose(rng).unwrap(),
        rng.gen_range(1..20),
        CORP.choose(rng).unwrap(),
        tld
    )
}

pub fn ipv4_private(rng: &mut ChaCha20Rng) -> String {
    match rng.gen_range(0..3) {
        0 => format!(
            "10.{}.{}.{}",
            rng.gen_range(0..255),
            rng.gen_range(0..255),
            rng.gen_range(2..254)
        ),
        1 => format!("192.168.{}.{}", rng.gen_range(0..255), rng.gen_range(2..254)),
        _ => format!(
            "172.{}.{}.{}",
            rng.gen_range(16..32),
            rng.gen_range(0..255),
            rng.gen_range(2..254)
        ),
    }
}

fn ssh_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn ssh_ed25519_pub_blob(rng: &mut ChaCha20Rng) -> Vec<u8> {
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &bytes(rng, 32));
    blob
}

pub fn ssh_public_key(rng: &mut ChaCha20Rng) -> String {
    let blob = ssh_ed25519_pub_blob(rng);
    format!(
        "ssh-ed25519 {} {}@{}",
        STANDARD.encode(blob),
        username(rng),
        hostname_internal(rng)
    )
}

/// A passphrase-protected OpenSSH private key container whose encrypted
/// section is random bytes. It is structurally what `ssh-keygen` writes for
/// an encrypted ed25519 key, but there is no passphrase that opens it, so
/// cracking attempts never finish.
pub fn ssh_private_key(rng: &mut ChaCha20Rng) -> String {
    let mut out = Vec::new();
    out.extend_from_slice(b"openssh-key-v1\0");
    ssh_string(&mut out, b"aes256-ctr");
    ssh_string(&mut out, b"bcrypt");
    let mut kdf = Vec::new();
    ssh_string(&mut kdf, &bytes(rng, 16));
    kdf.extend_from_slice(&16u32.to_be_bytes());
    ssh_string(&mut out, &kdf);
    out.extend_from_slice(&1u32.to_be_bytes());
    ssh_string(&mut out, &ssh_ed25519_pub_blob(rng));
    let comment_len = rng.gen_range(8..28usize);
    let plain = 131 + comment_len;
    let padded = plain.div_ceil(16) * 16;
    ssh_string(&mut out, &bytes(rng, padded));
    let b64 = STANDARD.encode(out);
    let mut s = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    s
}

pub fn jwt(rng: &mut ChaCha20Rng, now: i64) -> String {
    let header = r#"{"alg":"HS256","typ":"JWT"}"#;
    let iat = now - rng.gen_range(3_600..8_000_000);
    let payload = format!(
        r#"{{"sub":"{}","iat":{},"exp":{},"scope":"offline_access"}}"#,
        uuid(rng),
        iat,
        iat + 31_536_000
    );
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(bytes(rng, 32))
    )
}

/// All `{{fake:KIND}}` kinds, for validation and docs.
pub const KINDS: &[&str] = &[
    "aws_access_key",
    "aws_secret_key",
    "github_token",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "slack_token",
    "npm_token",
    "api_key",
    "eth_address",
    "eth_private_key",
    "btc_address",
    "btc_wif",
    "sol_address",
    "password",
    "pin",
    "username",
    "email",
    "hostname",
    "ipv4",
    "db_url",
    "jwt",
    "totp_secret",
    "ssh_private_key",
    "ssh_public_key",
];

/// Kinds whose value is worth recording as a tracking marker.
pub fn is_marker_kind(kind: &str) -> bool {
    !matches!(kind, "hostname" | "ipv4" | "pin" | "username")
}

pub fn generate(kind: &str, rng: &mut ChaCha20Rng, now: i64) -> Option<String> {
    Some(match kind {
        "aws_access_key" => format!("AKIA{}", chars(rng, BASE32, 16)),
        "aws_secret_key" => chars(rng, BASE64, 40),
        "github_token" => format!("ghp_{}", chars(rng, ALNUM, 36)),
        "openai_key" => {
            if rng.gen_bool(0.5) {
                format!("sk-proj-{}T3BlbkFJ{}", chars(rng, URLSAFE, 74), chars(rng, URLSAFE, 74))
            } else {
                format!("sk-{}T3BlbkFJ{}", chars(rng, ALNUM, 20), chars(rng, ALNUM, 20))
            }
        }
        "anthropic_key" => format!("sk-ant-api03-{}AA", chars(rng, URLSAFE, 93)),
        "google_api_key" => format!("AIza{}", chars(rng, URLSAFE, 35)),
        "slack_token" => format!(
            "xoxb-{}-{}-{}",
            chars(rng, DIGITS, 12),
            chars(rng, DIGITS, 13),
            chars(rng, ALNUM, 24)
        ),
        "npm_token" => format!("npm_{}", chars(rng, ALNUM, 36)),
        "api_key" => chars_between(rng, ALNUM, 32, 48),
        "eth_address" => format!("0x{}", chars(rng, HEX, 40)),
        "eth_private_key" => chars(rng, HEX, 64),
        "btc_address" => {
            if rng.gen_bool(0.6) {
                format!("bc1q{}", chars(rng, BECH32, 38))
            } else {
                format!("1{}", chars(rng, BASE58, 33))
            }
        }
        "btc_wif" => format!("{}{}", ["K", "L"].choose(rng).unwrap(), chars(rng, BASE58, 51)),
        "sol_address" => chars(rng, BASE58, 44),
        "password" => password(rng),
        "pin" => chars_between(rng, DIGITS, 4, 6),
        "username" => username(rng),
        "email" => email(rng),
        "hostname" => hostname_internal(rng),
        "ipv4" => ipv4_private(rng),
        "db_url" => {
            let (scheme, port) = [("postgres", 5432), ("mysql", 3306), ("mongodb", 27017), ("redis", 6379)]
                .choose(rng)
                .copied()
                .unwrap();
            format!(
                "{scheme}://{}:{}@{}:{port}/{}",
                ["app", "admin", "svc", "root", "deploy"].choose(rng).unwrap(),
                chars_between(rng, ALNUM, 16, 24),
                hostname_internal(rng),
                ["main", "prod", "app", "core", "users"].choose(rng).unwrap()
            )
        }
        "jwt" => jwt(rng, now),
        "totp_secret" => chars(rng, BASE32, 32),
        "ssh_private_key" => ssh_private_key(rng),
        "ssh_public_key" => ssh_public_key(rng),
        _ => return None,
    })
}

const EVA_COMMON: &[&str] = &[
    "daiin", "ol", "chedy", "aiin", "shedy", "chol", "or", "ar", "chey", "qokeedy", "qokain", "dar", "shey", "qokedy",
    "qokaiin", "al", "dal", "okaiin", "qokeey", "chor", "okeey", "qokal", "okedy", "otedy", "shol", "dy", "okal",
    "cheey", "otaiin", "cheol", "qol", "lchedy", "okain", "otar", "sheey", "qokar", "otal", "s", "y", "sho", "cthy",
    "otain", "dain", "okar", "saiin", "sheol", "chdy", "sheedy", "otol", "qotedy", "chckhy", "cheody", "okol", "oteey",
    "qotain", "kaiin", "lkaiin", "oteedy", "okeedy", "sar", "qoky", "shy", "qotaiin", "qoteedy", "raiin", "dol",
    "qotal", "cthol", "cthor", "ykeedy", "opchedy", "kchy", "shody", "chody", "tedy", "sain", "oty", "chedal",
    "lkeedy", "dam", "olkeedy", "ytedy", "okchy", "keedy", "choky", "oky", "cthey", "chaiin", "ram", "shor", "pchedy",
    "qoteey",
];
const EVA_ONSET: &[(&str, u32)] = &[
    ("", 8),
    ("qo", 10),
    ("o", 10),
    ("ch", 12),
    ("sh", 8),
    ("d", 7),
    ("y", 4),
    ("s", 3),
    ("l", 3),
    ("cth", 2),
    ("ckh", 1),
    ("k", 3),
    ("t", 3),
    ("p", 1),
    ("f", 1),
    ("ych", 1),
    ("dch", 1),
    ("lch", 2),
    ("ot", 4),
    ("ok", 5),
];
const EVA_MID: &[(&str, u32)] = &[
    ("", 10),
    ("k", 9),
    ("t", 7),
    ("ke", 5),
    ("te", 3),
    ("kee", 4),
    ("tee", 2),
    ("e", 6),
    ("ee", 5),
    ("eo", 3),
    ("o", 6),
    ("a", 5),
    ("ch", 3),
    ("ckh", 1),
    ("cth", 1),
    ("l", 3),
    ("od", 2),
    ("ed", 2),
    ("eod", 1),
];
const EVA_CODA: &[(&str, u32)] = &[
    ("dy", 10),
    ("y", 10),
    ("aiin", 10),
    ("ain", 6),
    ("ol", 8),
    ("or", 6),
    ("ar", 6),
    ("al", 6),
    ("edy", 8),
    ("eey", 5),
    ("ey", 6),
    ("iin", 2),
    ("am", 2),
    ("om", 1),
    ("os", 1),
    ("s", 2),
    ("in", 2),
    ("an", 2),
    ("dal", 1),
    ("dar", 1),
];

fn weighted<'a>(rng: &mut ChaCha20Rng, table: &'a [(&'a str, u32)]) -> &'a str {
    let total: u32 = table.iter().map(|(_, w)| *w).sum();
    let mut roll = rng.gen_range(0..total);
    for (s, w) in table {
        if roll < *w {
            return s;
        }
        roll -= *w;
    }
    table[0].0
}

fn eva_word(rng: &mut ChaCha20Rng) -> String {
    if rng.gen_bool(0.45) {
        return EVA_COMMON.choose(rng).unwrap().to_string();
    }
    let mut w = String::new();
    w.push_str(weighted(rng, EVA_ONSET));
    w.push_str(weighted(rng, EVA_MID));
    w.push_str(weighted(rng, EVA_CODA));
    w
}

/// Text in the EVA transliteration alphabet of the Voynich manuscript.
///
/// The words are produced procedurally from the manuscript's well-known word
/// grammar (onset / gallows / suffix) mixed with its most frequent words, so
/// the text has the right statistics but differs on every device. Nobody has
/// deciphered Voynichese, and this text does not even encode anything.
pub fn voynich(rng: &mut ChaCha20Rng, words: usize) -> String {
    let mut out = String::new();
    let mut in_line = 0usize;
    let mut line_len = rng.gen_range(6..=10);
    for i in 0..words {
        if in_line == line_len {
            out.push('\n');
            in_line = 0;
            line_len = rng.gen_range(6..=10);
        } else if i > 0 {
            out.push(if rng.gen_bool(0.12) { ',' } else { '.' });
        }
        out.push_str(&eva_word(rng));
        in_line += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn rng(n: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([n; 32])
    }

    #[test]
    fn every_kind_generates_and_is_deterministic() {
        for kind in KINDS {
            let a = generate(kind, &mut rng(1), 1_700_000_000).unwrap();
            let b = generate(kind, &mut rng(1), 1_700_000_000).unwrap();
            let c = generate(kind, &mut rng(2), 1_700_000_000).unwrap();
            assert_eq!(a, b, "{kind} not deterministic");
            assert_ne!(a, c, "{kind} ignores the rng");
            assert!(!a.is_empty());
        }
        assert!(generate("credit_card", &mut rng(1), 0).is_none());
    }

    #[test]
    fn shapes_match_what_stealers_grep_for() {
        let mut r = rng(3);
        let k = generate("aws_access_key", &mut r, 0).unwrap();
        assert!(k.starts_with("AKIA") && k.len() == 20);
        assert_eq!(generate("aws_secret_key", &mut r, 0).unwrap().len(), 40);
        let g = generate("github_token", &mut r, 0).unwrap();
        assert!(g.starts_with("ghp_") && g.len() == 40);
        let e = generate("eth_address", &mut r, 0).unwrap();
        assert!(e.starts_with("0x") && e.len() == 42);
        assert_eq!(generate("jwt", &mut r, 1_700_000_000).unwrap().split('.').count(), 3);
    }

    #[test]
    fn ssh_key_is_a_wellformed_encrypted_container() {
        let key = ssh_private_key(&mut rng(4));
        assert!(key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(key.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        let body: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = STANDARD.decode(body).unwrap();
        assert!(raw.starts_with(b"openssh-key-v1\0"));
        // cipher name follows the magic: the key claims to be passphrase protected.
        assert_eq!(&raw[15..19], &10u32.to_be_bytes());
        assert_eq!(&raw[19..29], b"aes256-ctr");
        assert!(key.lines().all(|l| l.len() <= 70));
    }

    #[test]
    fn hostnames_and_ips_stay_in_reserved_space() {
        let mut r = rng(5);
        for _ in 0..200 {
            let h = hostname_internal(&mut r);
            assert!(
                h.ends_with(".internal") || h.ends_with(".lan") || h.ends_with(".local"),
                "{h}"
            );
            let ip = ipv4_private(&mut r);
            assert!(
                ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("172."),
                "{ip}"
            );
        }
    }

    #[test]
    fn voynich_uses_only_eva_letters_and_varies() {
        let a = voynich(&mut rng(6), 120);
        let b = voynich(&mut rng(7), 120);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| "acdefhiklmnopqrsty.,\n".contains(c)), "{a}");
        assert!(a.lines().count() >= 10);
        assert_eq!(a.split(['.', ',', '\n']).filter(|w| !w.is_empty()).count(), 120);
    }
}
