//! The program itself, used as a company would: keys, rules, two doors, `kill -9`.

use egress_gate::crypto::{hex, random};
use egress_gate::server::TICK;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_egress-gate");

/// What reached the place outside: address, token, text
type Arrived = mpsc::Receiver<(String, String, String)>;

struct Shop {
    dir: PathBuf,
    app: String,
    orders: String,
    gate: Option<Child>,
}

/// Below the ports a system gives to outgoing connections (Linux from 32768, macOS from 49152): one of those can be taken
/// by another test's connection before the gate gets to it.
fn free_port() -> u16 {
    loop {
        let port = 10_000 + u16::from_le_bytes(random()) % 22_000;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into()
}

impl Shop {
    fn new() -> Shop {
        let dir = std::env::temp_dir().join(format!("egress-gate-program-{}", hex(&random::<6>())));
        std::fs::create_dir(&dir).unwrap();
        let (app, orders) = (format!("127.0.0.1:{}", free_port()), format!("127.0.0.1:{}", free_port()));
        Shop { dir, app, orders, gate: None }
    }
    fn at(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().into()
    }
    /// One command, as typed. Gives what it printed, or what it complained about.
    fn cli(&self, args: &[&str]) -> Result<String, String> {
        let o = Command::new(EXE).args(args).current_dir(&self.dir).output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        if o.status.success() { Ok(text(&o.stdout)) } else { Err(text(&o.stderr)) }
    }
    fn start(&mut self) {
        let args = ["run", "gate", "--app", &self.app, "--orders", &self.orders];
        let said = std::fs::File::create(self.at("said")).unwrap();
        let gate = Command::new(EXE).args(args).current_dir(&self.dir).stderr(said).spawn().unwrap();
        let gate = self.gate.insert(gate);
        let until = Instant::now() + Duration::from_secs(20);
        while ureq::get(format!("http://{}/health", self.app)).call().is_err() {
            let ended = gate.try_wait().unwrap();
            if ended.is_some() || Instant::now() > until {
                let said = std::fs::read_to_string(self.dir.join("said")).unwrap();
                panic!("the gate didn't start ({ended:?}): {said}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    /// What `kill -9` does: no goodbye, nothing finished.
    fn kill(&mut self) {
        if let Some(mut g) = self.gate.take() {
            g.kill().unwrap();
            g.wait().unwrap();
        }
    }
    /// Every customer the journal says has left. The gate must be stopped.
    fn written(&self) -> BTreeSet<String> {
        let log = self.cli(&["log", "gate"]).unwrap();
        let records = log.lines().filter_map(|l| l.trim().strip_prefix("customers/")?.split_whitespace().next());
        records.map(String::from).collect()
    }
    fn post(&self, path: &str, v: &Value) -> (u16, Value) {
        let mut r = agent().post(format!("http://{}{path}", self.app)).send(v.to_string()).unwrap();
        (r.status().as_u16(), serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap())
    }
    fn open(&self, pass: &str, items: &[Value]) -> (u16, Value) {
        self.post("/v1/open", &json!({"pass": pass, "items": items}))
    }
}

impl Drop for Shop {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rules(mia: &str, sam: &str, place: &str) -> String {
    format!(
        r#"
company = "Shop"
[data.customers]
name = "personal"
card = "secret"
[care.personal]
person_per_day = 100
everyone_per_day = 1000
[care.secret]
person_per_day = 5
everyone_per_day = 50
[role.support]
may_see = ["customers.name"]
may_send = ["bank"]
at_once = 10
per_hour = 100
per_day = 100
[role.lead]
may_see = ["customers.*"]
at_once = 10
per_hour = 50
per_day = 50
may_approve = true
[person."mia@example.com"]
role = "support"
key = "{mia}"
[person."sam@example.com"]
role = "lead"
key = "{sam}"
[everyone]
per_hour = 1000
per_day = 1000
[send_to.bank]
url = "{place}/pay"
may_receive = ["customers.card"]
at_once = 5
per_day = 20
token = "for the bank"
[alerts]
url = "{place}/alerts"
[lock]
refusals = 30
decoys = ["customers/399"]
"#
    )
}

/// Somebody outside who writes down what arrives, and answers by sending the caller somewhere else.
fn outside() -> (String, Arrived) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let at = format!("http://127.0.0.1:{}", server.server_addr().to_ip().unwrap().port());
    let (out, got) = mpsc::channel();
    let elsewhere = format!("{at}/elsewhere");
    std::thread::spawn(move || {
        for mut r in server.incoming_requests() {
            let mut body = String::new();
            r.as_reader().read_to_string(&mut body).unwrap();
            let token = r.headers().iter().find(|h| h.field.equiv("authorization")).map(|h| h.value.to_string());
            if let Some(x) = r.url().strip_prefix("/keys/") {
                let keys = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x, "kid": "1"}]});
                let _ = r.respond(tiny_http::Response::from_string(keys.to_string()));
                continue;
            }
            let _ = out.send((r.url().to_string(), token.unwrap_or_default(), body));
            let to = tiny_http::Header::from_bytes("location", elsewhere.as_bytes()).unwrap();
            let _ = r.respond(tiny_http::Response::empty(307).with_header(to));
        }
    });
    (at, got)
}

fn set_up() -> (Shop, String, Vec<Value>, Arrived) {
    let mut s = Shop::new();
    let owner = s.cli(&["key", "owner.key"]).unwrap();
    let (mia, sam) = (s.cli(&["key", "mia.key"]).unwrap(), s.cli(&["key", "sam.key"]).unwrap());
    let public = s.cli(&["init", "gate", "--owner", &owner]).unwrap();
    let (place, got) = outside();
    std::fs::write(s.at("rules.toml"), rules(&mia, &sam, &place)).unwrap();
    assert!(s.cli(&["check", "rules.toml"]).unwrap().contains("support: at most 100 records in 24 hours"));
    s.cli(&["seal", "rules.toml", "--key", "owner.key", "--gate", &public]).unwrap();
    s.start();
    let pass = s.cli(&["pass", "--key", "mia.key", "--as", "mia@example.com", "--gate", &public]).unwrap();
    assert_eq!(s.open(&pass, &[]).0, 403, "no rules yet");
    s.cli(&["rules", "rules.sealed", "--gate-at", &format!("http://{}", s.orders)]).unwrap();
    let plain: Vec<Value> = (0..400)
        .map(|i| json!({"table": "customers", "record": i.to_string(), "fields": {"name": format!("N{i}"), "card": format!("C{i}")}}))
        .collect();
    let (code, sealed) = s.post("/v1/seal", &json!({"items": plain}));
    assert_eq!(code, 200, "{sealed}");
    (s, pass, sealed["items"].as_array().unwrap().clone(), got)
}

fn only(row: &Value, field: &str) -> Value {
    json!({"table": row["table"], "record": row["record"], "fields": {field: row["fields"][field]}})
}

#[test]
fn from_the_first_key_to_the_log() {
    let (s, pass, rows, got) = set_up();
    let (code, v) = s.open(&pass, &[only(&rows[3], "name")]);
    assert_eq!((code, &v["items"][0]["fields"]["name"]), (200, &json!("N3")));

    let door = format!("http://{}", s.orders);
    let big: Vec<Value> = rows[20..40].iter().map(|r| only(r, "name")).collect();
    let (code, v) = s.open(&pass, &big);
    assert_eq!(code, 403);
    let wait = v["reference"].as_str().unwrap().to_string();
    let sam = ["--key", "sam.key", "--as", "sam@example.com", "--gate-at", &door];
    assert!(s.cli(&[&["look", &wait], &sam[..]].concat()).unwrap().contains("\"records\": 20"));
    s.cli(&[&["approve", &wait], &sam[..]].concat()).unwrap();
    assert_eq!(s.open(&pass, &big).0, 200);

    // Sent by the gate itself, with the place's token; its answer "go elsewhere" is not followed.
    let send = json!({"pass": pass, "to": "bank", "items": [only(&rows[9], "card")], "body": {"card": "{{customers/9/card}}"}});
    assert_eq!(s.post("/v1/send", &send), (200, json!({"released": true, "status": 307})));
    // The alert is sent after the answer. Once both are there, whoever followed "go elsewhere" gets a moment to arrive.
    let (mut arrived, until) = (vec![], Instant::now() + Duration::from_secs(20));
    let here =
        |a: &[(String, String, String)], url: &str, part: &str| a.iter().any(|(u, _, b)| u == url && b.contains(part));
    while !(here(&arrived, "/pay", "C9") && here(&arrived, "/alerts", "20 records at once")) && Instant::now() < until {
        arrived.extend(got.recv_timeout(Duration::from_millis(100)));
    }
    std::thread::sleep(Duration::from_millis(300));
    arrived.extend(got.try_iter());
    let paid: Vec<_> = arrived.iter().filter(|(u, _, _)| u == "/pay").collect();
    assert_eq!(paid.len(), 1);
    assert_eq!((paid[0].1.as_str(), paid[0].2.as_str()), ("Bearer for the bank", r#"{"card":"C9"}"#));
    assert!(arrived.iter().all(|(u, _, _)| u != "/elsewhere"));
    // The alerts name people and reasons, no records and no values.
    let told: Vec<&String> = arrived.iter().filter(|(u, _, _)| u == "/alerts").map(|(_, _, b)| b).collect();
    assert!(told.iter().any(|b| b.contains("20 records at once, 10 allowed")), "{told:?}");
    assert!(told.iter().all(|b| !b.contains("customers/") && !b.contains("N2")));

    // Who reads the alerts must not learn which records are the traps. The gate's own log says it.
    for _ in 0..2 {
        assert_eq!(s.open(&pass, &[only(&rows[399], "name")]).0, 403);
    }
    let mut after = vec![];
    while after.len() < 3 {
        after.push(got.recv_timeout(Duration::from_secs(20)).expect("refused, locked, refused again").2);
    }
    // Only the reasons: a time or a reference has "399" in it now and then.
    let why: Vec<String> = after.iter().map(|b| serde_json::from_str::<Value>(b).unwrap()["why"].to_string()).collect();
    assert!(why.iter().all(|w| w.contains("asked for a decoy") && !w.contains("399")), "{after:?}");
    assert!(after.iter().all(|b| !b.contains("customers/")), "{after:?}");
    assert!(s.cli(&["log", "gate"]).unwrap().contains("asked for the decoy customers/399"));

    let log = s.cli(&["log", "gate"]).unwrap();
    for part in ["customers/3  name", "sam@example.com said yes", "LEFT to bank", "refused"] {
        assert!(log.contains(part), "{part}: {log}");
    }
    assert!(s.cli(&["report", "gate"]).unwrap().contains("support"));
    assert!(s.cli(&["run", "gate"]).unwrap_err().contains("another gate is using it"));

    // With its key elsewhere, the folder alone opens nothing.
    std::fs::rename(s.at("gate/gate.key"), s.at("elsewhere.key")).unwrap();
    assert!(s.cli(&["log", "gate"]).is_err());
    assert_eq!(s.cli(&["log", "gate", "--key", "elsewhere.key"]).unwrap(), log);
    for f in std::fs::read_dir(s.at("gate")).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        // "mia" alone stands in 1 of 25 encrypted journals by luck.
        assert!(!text.contains("mia@") && !text.contains("customers") && !text.contains("per_day"));
    }
}

#[test]
fn the_companys_own_sign_in_speaks_for_people() {
    let (mut s, _, rows, _) = set_up();
    let (place, _got) = outside();
    let company = egress_gate::crypto::OwnKey::new();
    let x = company.public().strip_prefix("ed25519:").unwrap();
    let text = std::fs::read_to_string(s.at("rules.toml")).unwrap()
        + &format!(
            "\n[sign_in]\nissuer = \"https://login.shop\"\naudience = \"shop\"\nkeys_url = \"{place}/keys/{x}\"\n"
        )
        + "role_claim = \"groups\"\n[sign_in.roles]\n\"g1\" = \"support\"\n";
    std::fs::write(s.at("rules.toml"), text).unwrap();
    let door = format!("http://{}", s.orders);
    let health: Value =
        serde_json::from_str(&ureq::get(format!("{door}/health")).call().unwrap().body_mut().read_to_string().unwrap())
            .unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    s.cli(&["seal", "rules.toml", "--key", "owner.key", "--gate", health["public"].as_str().unwrap()]).unwrap();
    s.cli(&["rules", "rules.sealed", "--gate-at", &door]).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let token = |who: &str| {
        let t = json!({"iss": "https://login.shop", "aud": "shop", "iat": now, "exp": now + 3600, "email": who, "groups": ["g1"]});
        company.sign(&t).unwrap()
    };
    let name = [only(&rows[1], "name")];
    for restarted in [false, true] {
        let until = Instant::now() + Duration::from_secs(10);
        while s.open(&token("lee@example.com"), &name).0 != 200 {
            assert!(Instant::now() < until, "restarted: {restarted}");
        }
        assert_eq!(s.open(&token("mia@example.com"), &name).0, 403, "has a key of her own");
        s.kill();
        s.start();
    }
}

#[test]
fn killed_in_the_middle_of_work_it_still_counts_right() {
    let (mut s, pass, rows, _) = set_up();
    let mut left = BTreeSet::new();
    for round in 0..8 {
        let (url, out) = (format!("http://{}/v1/open", s.app), mpsc::channel());
        let workers: Vec<_> = (0..6)
            .map(|w| {
                let (url, pass, out) = (url.clone(), pass.clone(), out.0.clone());
                let rows: Vec<Value> = rows[(round * 48 + w * 8)..][..8].iter().map(|r| only(r, "name")).collect();
                std::thread::spawn(move || {
                    for r in rows {
                        let Ok(a) = agent().post(&url).send(json!({"pass": pass, "items": [r]}).to_string()) else {
                            return;
                        };
                        if a.status() == 200 {
                            let _ = out.send(r["record"].as_str().unwrap().to_string());
                        }
                    }
                })
            })
            .collect();
        // In the middle on any computer: after a few answers, with up to six on their way. Together below the limit, so
        // that every kill meets a gate that is giving something out.
        for _ in 0..3 + round % 4 {
            left.insert(out.1.recv_timeout(Duration::from_secs(20)).unwrap());
        }
        s.kill();
        workers.into_iter().for_each(|w| w.join().unwrap());
        drop(out.0);
        left.extend(out.1);
        let written = s.written();
        assert!(left.is_subset(&written), "left and not written down: {:?}", left.difference(&written));
        s.start();
    }
    for r in &rows {
        if s.open(&pass, &[only(r, "name")]).0 == 200 {
            left.insert(r["record"].as_str().unwrap().into());
        } else {
            break;
        }
    }
    // Written down and then killed before the answer: that record is counted and never left, so fewer may have left than
    // the limit, never more. How many fewer is the disk's speed (78 of 100 on a busy one), so that isn't a number here.
    s.kill();
    let written = s.written();
    assert_eq!(written.len(), 100, "the limit, to the record");
    assert!(left.is_subset(&written), "left and not written down: {:?}", left.difference(&written));
}

#[test]
fn with_a_full_disk_nothing_leaves() {
    let (mut s, pass, rows, _) = set_up();
    s.kill();
    // The journal may grow by less than a kilobyte or so more; then every write fails, as on a full disk.
    let blocks = std::fs::metadata(s.at("gate/journal")).unwrap().len() / 512 + 3;
    let line = format!("trap '' XFSZ; ulimit -f {blocks}; exec {EXE} run gate --app {} --orders {}", s.app, s.orders);
    s.gate = Some(Command::new("sh").args(["-c", &line]).current_dir(&s.dir).stderr(Stdio::null()).spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(20);
    while ureq::get(format!("http://{}/health", s.app)).call().is_err() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    let left: Vec<u16> = rows[..20].iter().map(|r| s.open(&pass, &[only(r, "name")]).0).collect();
    let n = left.iter().filter(|c| **c == 200).count();
    assert!((1..10).contains(&n), "{left:?}");
    s.kill();
    assert_eq!(s.cli(&["log", "gate"]).unwrap().matches("LEFT").count(), n, "what left and what was written down");
}

#[test]
fn every_refusal_looks_the_same() {
    let (s, pass, rows, _) = set_up();
    let wrong = json!({"table": "customers", "record": "1", "fields": {"name": rows[1]["fields"]["card"]}});
    let unknown = json!({"table": "salaries", "record": "1", "fields": {"amount": "iow1.AAAA"}});
    let many: Vec<Value> = rows.iter().map(|r| only(r, "name")).collect();
    let cases: [(&str, &str, Vec<Value>); 5] = [
        ("may not see it", &pass, vec![only(&rows[1], "card")]),
        ("isn't what it is called", &pass, vec![wrong]),
        ("isn't in the rules", &pass, vec![unknown]),
        ("nobody known", "no pass", vec![only(&rows[1], "name")]),
        ("far too many", &pass, many),
    ];
    let mut shapes = BTreeSet::new();
    for (why, pass, items) in &cases {
        let mut fastest = Duration::MAX;
        for _ in 0..4 {
            let came = Instant::now();
            let (code, v) = s.open(pass, items);
            let took = came.elapsed();
            // Never before the tick. How long after it is the computer's business: 82 ms on one of GitHub's.
            assert!(took >= TICK, "{why}: {took:?}");
            fastest = fastest.min(took);
            let length = v["reference"].as_str().unwrap().len();
            shapes.insert((code, v.as_object().unwrap().keys().cloned().collect::<Vec<_>>(), length));
        }
        assert!(fastest < TICK * 2, "{why} always takes a tick longer: {fastest:?}");
    }
    assert_eq!(shapes.len(), 1, "{shapes:?}");
}

#[test]
fn a_key_others_can_read_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let s = Shop::new();
    let owner = s.cli(&["key", "owner.key"]).unwrap();
    s.cli(&["init", "gate", "--owner", &owner]).unwrap();
    assert!(s.cli(&["init", "gate", "--owner", &owner]).is_err(), "a second time would lose the key");
    std::fs::set_permissions(Path::new(&s.at("gate/gate.key")), PermissionsExt::from_mode(0o644)).unwrap();
    assert!(s.cli(&["run", "gate"]).unwrap_err().contains("others on this computer can read it"));
}

/// The owner's copy of the rules under a password, as the form in the browser locks it (age-encryption 0.3.1).
#[test]
fn the_owners_locked_rules_are_checked_and_sealed_with_the_password() {
    let (s, ..) = set_up();
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rules-from-the-form.toml.age");
    let with = |password: &str, args: &[&str]| {
        let mut p = Command::new(EXE)
            .args(args)
            .current_dir(&s.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(password.as_bytes()).unwrap();
        let o = p.wait_with_output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
    };
    let (good, said) = with("a few words in a row\n", &["check", file]);
    assert!(good && said.contains("Corner Shop protects customers"), "{said}");
    let (good, said) = with("a few words in a raw\n", &["check", file]);
    assert!(!good && said.contains("isn't its password") && !said.contains("Corner Shop"), "{said}");

    // Sealed from it, for the gate's own file, and the running gate takes it.
    let seal = ["seal", file, "--key", "owner.key", "--gate", "gate/gate.pub", "--out", "new.sealed"];
    std::thread::sleep(Duration::from_millis(1100));
    let (good, said) = with("a few words in a row", &seal);
    assert!(good, "{said}");
    s.cli(&["rules", "new.sealed", "--gate-at", &format!("http://{}", s.orders)]).unwrap();
}

/// A gate of version 0.1: one lock on its rules, and no gate.pub. It says what to do, and its data still opens.
#[test]
fn a_gate_of_the_version_before_is_brought_along() {
    let (mut s, pass, rows, _) = set_up();
    s.kill();
    std::fs::remove_file(s.at("gate/gate.pub")).unwrap();
    std::fs::write(s.at("gate/rules.sealed"), "AAAA").unwrap();
    let e = s.cli(&["run", "gate"]).unwrap_err();
    assert!(e.contains("seal them again") && e.contains("gate.pub"), "{e}");
    std::thread::sleep(Duration::from_millis(1100));
    s.cli(&["seal", "rules.toml", "--key", "owner.key", "--gate", "gate/gate.pub", "--out", "gate/rules.sealed"])
        .unwrap();
    s.start();
    assert_eq!(s.open(&pass, &[only(&rows[1], "name")]).0, 200);
}
