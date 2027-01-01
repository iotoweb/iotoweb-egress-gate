//! The one program: it is the gate, and it is what the owner and the people who approve use on their own computers.

use egress_gate::crypto::{GateKeys, OwnKey, gate_name, hex, random};
use egress_gate::gate::{self, Gate, OWNER};
use egress_gate::journal::Journal;
use egress_gate::locked;
use egress_gate::pass::{Claims, PASS, SELF};
use egress_gate::rules::{self, Rules};
use egress_gate::server;
use egress_gate::state::Event;
use egress_gate::{DAY, HOUR, Time, when};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use zeroize::Zeroizing;

const HELP: &str = "\
egress-gate: what may leave is decided by your rules, and counted by the gate

On the owner's computer
  egress-gate key owner.key                          a new key; prints its public half
  egress-gate check rules.toml                       the rules in plain words, and the worst day
  egress-gate seal rules.toml --key owner.key --gate gate.pub --out rules.sealed
  (both also take rules.toml.age, the rules under a password, and ask for it)

On the gate's computer
  egress-gate init FOLDER --owner ed25519:…          a new gate; its public key is FOLDER/gate.pub
  egress-gate run FOLDER [--app 127.0.0.1:7811] [--orders 127.0.0.1:7812]
  egress-gate log FOLDER                             everything it decided, and what left
  egress-gate report FOLDER                          how much people really use, to set limits by
  (run, log and report: --key FILE if gate.key lies somewhere else, as it should)

Orders, signed with your own key (--gate-at is the orders door, http://127.0.0.1:7812)
  egress-gate rules rules.sealed                     new rules for a running gate
  egress-gate look REFERENCE --key me.key --as me@example.com
  egress-gate approve REFERENCE --key me.key --as me@example.com
  egress-gate unlock PERSON --key owner.key

A pass, for an agent or a script
  egress-gate pass --key me.key --as me@example.com --gate gate.pub [--hours 1] [--at-most 10] [--only customers.name]
";

type Done = Result<(), String>;

struct Args {
    plain: Vec<String>,
    named: BTreeMap<String, Vec<String>>,
}

impl Args {
    fn read(known: &[&str]) -> Result<Args, String> {
        let (mut plain, mut named) = (Vec::new(), BTreeMap::<String, Vec<String>>::new());
        let mut all = std::env::args().skip(2);
        while let Some(a) = all.next() {
            match a.strip_prefix("--") {
                Some(n) if known.contains(&n) => {
                    named.entry(n.into()).or_default().push(all.next().ok_or(format!("--{n} needs a value"))?)
                }
                Some(n) => return Err(format!("--{n} isn't known here")),
                None => plain.push(a),
            }
        }
        Ok(Args { plain, named })
    }
    fn first(&self, what: &str) -> Result<&str, String> {
        self.plain.first().map(String::as_str).ok_or(format!("{what} is missing"))
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.named.get(name)?.last().map(String::as_str)
    }
    fn need(&self, name: &str) -> Result<&str, String> {
        self.get(name).ok_or(format!("--{name} is missing"))
    }
}

fn text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

/// The rules as text. Under a password they are opened in memory only: in the open they never lie on a disk.
fn rules_text(path: &str) -> Result<Zeroizing<String>, String> {
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|e| format!("{path}: {e}"))?);
    let plain = if locked::is_locked(&bytes) {
        locked::open(&bytes, &password(path)?).map_err(|e| format!("{path}: {e}"))?
    } else {
        bytes
    };
    std::str::from_utf8(&plain).map(|t| Zeroizing::new(t.to_string())).map_err(|_| format!("{path}: not a text file"))
}

/// Asked for without showing it. A script hands it in as one line instead; an argument would stand in the list of
/// running programs, where everybody on the computer can read it.
fn password(path: &str) -> Result<Zeroizing<String>, String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("Password of {path}: "))
            .map(Zeroizing::new)
            .map_err(|e| e.to_string());
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string()))
}

/// A gate's public key as it is, or the file it lies in.
fn public_key(given: &str) -> Result<String, String> {
    if given.starts_with("gate:") { Ok(given.into()) } else { text(given).map(|t| t.trim().to_string()) }
}

fn now() -> Time {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as Time)
}

fn key() -> Done {
    use std::io::Write;
    let a = Args::read(&[])?;
    let path = a.first("the file for the key")?;
    let k = OwnKey::new();
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path).and_then(|mut f| f.write_all(k.pem().as_bytes())).map_err(|e| format!("{path}: {e}"))?;
    println!("{}", k.public());
    eprintln!("{path} is the private half: it stays on this computer. The line above belongs in the rules.");
    Ok(())
}

fn check() -> Done {
    let a = Args::read(&[])?;
    println!("{}", Rules::read(&rules_text(a.first("the rules file")?)?)?.explain());
    Ok(())
}

fn seal() -> Done {
    let a = Args::read(&["key", "gate", "out"])?;
    let owner = OwnKey::from_pem(&text(a.need("key")?)?)?;
    let gate = public_key(a.need("gate")?)?;
    let sealed = rules::seal(&rules_text(a.first("the rules file")?)?, &gate, &owner, now())?;
    let out = a.get("out").unwrap_or("rules.sealed");
    std::fs::write(out, sealed).map_err(|e| format!("{out}: {e}"))?;
    eprintln!("{out}: signed, and readable by gate {} only.", gate_name(&gate));
    Ok(())
}

fn init() -> Done {
    let a = Args::read(&["owner"])?;
    let dir = a.first("the gate's folder")?;
    println!("{}", gate::init(Path::new(dir), a.need("owner")?)?);
    eprintln!(
        "The line above is also in {dir}/gate.pub. Take that file to the owner's computer: the rules are encrypted"
    );
    eprintln!(
        "for it (egress-gate seal), and it is no secret. gate.key is: whoever has it and the database has the data."
    );
    eprintln!("Keep one copy of gate.key somewhere safe; without it nothing opens again.");
    Ok(())
}

/// The gate's folder, and its key: from there, or from where --key says.
fn folder(a: &Args) -> Result<(&Path, GateKeys), String> {
    let dir = Path::new(a.first("the gate's folder")?);
    Ok((dir, gate::read_key(&a.get("key").map_or(dir.join("gate.key"), Into::into))?))
}

fn run() -> Done {
    let a = Args::read(&["app", "orders", "key"])?;
    server::keep_memory_private();
    let (dir, keys) = folder(&a)?;
    let name = gate_name(&keys.public());
    let gate = Gate::open_with(dir, keys, gate::steady_clock(), server::poster(), server::teller(name.clone()))?;
    let (app, orders) = (a.get("app").unwrap_or("127.0.0.1:7811"), a.get("orders").unwrap_or("127.0.0.1:7812"));
    let (app_door, order_door) = (server::listen(app)?, server::listen(orders)?);
    let state = match gate.rules() {
        None => "NO RULES YET, so everything is refused",
        Some(r) if r.watch_only => "WATCH ONLY: nothing is stopped",
        Some(_) => "the rules decide",
    };
    eprintln!("gate {name}: {state}. Apps: {app}. Orders: {orders}, which apps must not reach.");
    server::run(Arc::new(gate), app_door, order_door);
    Ok(())
}

fn hand_over(a: &Args, path: &str, body: &str) -> Done {
    let at = a.get("gate-at").unwrap_or("http://127.0.0.1:7812");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let mut r = agent.post(format!("{at}{path}")).send(body).map_err(|e| format!("{at}: {e}"))?;
    let said = r.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&said).map_err(|_| said.clone())?;
    if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
        return Err(e.into());
    }
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or(said));
    Ok(())
}

fn push_rules() -> Done {
    let a = Args::read(&["gate-at"])?;
    hand_over(&a, "/v1/rules", &text(a.first("the sealed rules")?)?)
}

fn order(what: &str) -> Done {
    let a = Args::read(&["key", "as", "gate-at"])?;
    let about = a.first("the reference, or the person,")?;
    let key = OwnKey::from_pem(&text(a.need("key")?)?)?;
    let at = a.get("gate-at").unwrap_or("http://127.0.0.1:7812");
    let health = ureq::get(format!("{at}/health")).call().and_then(|mut r| r.body_mut().read_to_string());
    let health: serde_json::Value =
        serde_json::from_str(&health.map_err(|e| format!("{at}: {e}"))?).map_err(|e| e.to_string())?;
    let gate = health["gate"].as_str().ok_or("that isn't a gate's orders door")?;
    hand_over(&a, "/v1/order", &gate::give_order(&key, a.get("as").unwrap_or(OWNER), gate, what, about, now())?)
}

fn pass() -> Done {
    let a = Args::read(&["key", "as", "gate", "hours", "at-most", "only"])?;
    let number = |n: &str| a.get(n).map(|v| v.parse::<i64>().map_err(|_| format!("--{n} is a number"))).transpose();
    let gate = a.need("gate")?;
    let signed = OwnKey::from_pem(&text(a.need("key")?)?)?.sign(&Claims {
        what: PASS.into(),
        iss: SELF.into(),
        sub: a.need("as")?.into(),
        // The key, its file, or the short name the gate gives itself when it starts.
        aud: if gate.starts_with("gate:") || Path::new(gate).is_file() {
            gate_name(&public_key(gate)?)
        } else {
            gate.into()
        },
        iat: now(),
        exp: now() + number("hours")?.unwrap_or(1) * HOUR,
        jti: hex(&random::<16>()),
        at_most: number("at-most")?.map(|n| n.max(0) as usize),
        only: a.named.get("only").cloned(),
    })?;
    println!("{signed}");
    Ok(())
}

fn log() -> Done {
    let a = Args::read(&["key"])?;
    let (dir, keys) = folder(&a)?;
    let count = |n: usize| if n == 1 { "1 record".to_string() } else { format!("{n} records") };
    Journal::read(&dir.join("journal"), &keys, |e| match e {
        Event::Started { at } => println!("{}  the gate started", when(at)),
        Event::Rules { at, version } => println!("{}  new rules, version {version}", when(at)),
        Event::Released { at, person, items, to, would_refuse, approved, .. } => {
            let to = to.map_or(String::new(), |t| format!(" to {t}"));
            println!("{}  LEFT{to}  {}  {person}", when(at), count(items.len()));
            for i in items {
                println!("{:22}{}/{}  {}", "", i.table, i.record, i.fields.join(", "));
            }
            if let Some((by, _)) = approved {
                println!("{:22}{by} said yes", "");
            }
            for w in would_refuse {
                println!("{:22}the rules would have said no: {w}", "");
            }
        }
        Event::Refused { at, reference, person, why, items, not_listed, .. } => {
            let who = person.unwrap_or("nobody known".into());
            println!("{}  refused {reference}  {}  {who}", when(at), count(items.len()));
            for w in why {
                println!("{:22}{w}", "");
            }
            if not_listed > 0 {
                println!("{:22}and {not_listed} more before it, not listed", "");
            }
        }
        Event::Locked { at, person, why } => println!("{}  LOCKED OUT  {person}: {why}", when(at)),
        Event::Unlocked { at, person, by } => println!("{}  unlocked  {person}, by {by}", when(at)),
        Event::Approved { at, reference, by, .. } => println!("{}  {by} said yes to {reference}", when(at)),
        Event::Order { .. } => {}
    })
}

/// What people really used, a day at a time. Limits set by guessing are either in the way or worth nothing.
fn report() -> Done {
    let a = Args::read(&["key"])?;
    let (dir, keys) = folder(&a)?;
    type Day = (BTreeSet<(String, String)>, usize);
    let mut used: BTreeMap<(String, String, Time), Day> = BTreeMap::new();
    let (mut asked, mut stopped) = (0usize, 0usize);
    Journal::read(&dir.join("journal"), &keys, |e| match e {
        Event::Released { at, person, role, items, to: None, would_refuse, .. } => {
            let day = used.entry((role, person, at.div_euclid(DAY))).or_default();
            day.1 = day.1.max(items.len());
            day.0.extend(items.into_iter().map(|i| (i.table, i.record)));
            asked += 1;
            stopped += usize::from(!would_refuse.is_empty());
        }
        Event::Refused { person: Some(_), .. } => {
            asked += 1;
            stopped += 1;
        }
        _ => {}
    })?;
    println!("{asked} requests, {stopped} of them stopped (or, while the rules only watch, would have been)\n");
    let roles: BTreeSet<&String> = used.keys().map(|(r, _, _)| r).collect();
    println!("{:<16}{:>12}{:>14}{:>14}{:>14}", "role", "person-days", "usual day", "busiest day", "most at once");
    for role in roles {
        let mut days: Vec<usize> = used.iter().filter(|((r, _, _), _)| r == role).map(|(_, d)| d.0.len()).collect();
        days.sort();
        let most = used.iter().filter(|((r, _, _), _)| r == role).map(|(_, d)| d.1).max().unwrap_or(0);
        println!("{role:<16}{:>12}{:>14}{:>14}{most:>14}", days.len(), days[days.len() / 2], days[days.len() - 1]);
    }
    println!("\nRecords, each counted once a day. A limit a little above the busiest day is out of everybody's way.");
    Ok(())
}

fn main() {
    let done = match std::env::args().nth(1).as_deref() {
        Some("key") => key(),
        Some("check") => check(),
        Some("seal") => seal(),
        Some("init") => init(),
        Some("run") => run(),
        Some("rules") => push_rules(),
        Some(o @ ("look" | "approve" | "unlock")) => order(o),
        Some("pass") => pass(),
        Some("log") => log(),
        Some("report") => report(),
        Some("--version") => {
            println!("egress-gate {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{HELP}");
            Ok(())
        }
        Some(other) => Err(format!("\"{other}\" isn't known. egress-gate help")),
    };
    if let Err(e) = done {
        eprintln!("egress-gate: {e}");
        std::process::exit(1);
    }
}
