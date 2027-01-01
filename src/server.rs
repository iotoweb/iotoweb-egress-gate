//! Two doors. The app's: seal, open, send. And the one for people who give orders, which the app must not reach.

use crate::crypto::{random, read_key_set};
use crate::gate::{Answer, Asked, DECOY, Gate, OpenRequest, Post, SendRequest, Tell};
use crate::state::Event;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

/// A refusal leaves only on a full tick of this since the request came in, so its time doesn't tell its reason.
pub const TICK: Duration = Duration::from_millis(100);
/// And then up to this much later, by chance. A computer wakes a moment later or earlier after a longer or shorter sleep,
/// and a few tenths of a millisecond can be found in a few hundred tries; among twenty by chance they can't.
const BLUR_MICROS: u32 = 20_000;
const MOST_BYTES: u64 = 8 * 1024 * 1024;
const MOST_AT_ONCE: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealRequest {
    items: Vec<Asked>,
}

fn reply(r: Request, code: u16, v: &Value) {
    let json = Header::from_bytes("content-type", "application/json").expect("a plain header");
    let _ = r.respond(Response::from_string(v.to_string()).with_status_code(code).with_header(json));
}

fn body(r: &mut Request) -> Result<String, String> {
    let mut s = String::new();
    r.as_reader().take(MOST_BYTES + 1).read_to_string(&mut s).map_err(|_| "not text".to_string())?;
    if s.len() as u64 > MOST_BYTES { Err(format!("more than {MOST_BYTES} bytes")) } else { Ok(s) }
}

fn refused(r: Request, came: Instant, reference: String) {
    let ticks = came.elapsed().as_nanos() / TICK.as_nanos() + 1;
    let blur = Duration::from_micros((u32::from_le_bytes(random()) % BLUR_MICROS).into());
    std::thread::sleep((TICK * ticks as u32 + blur).saturating_sub(came.elapsed()));
    reply(r, 403, &json!({"released": false, "reference": reference}));
}

fn app(gate: &Gate, mut r: Request) {
    let came = Instant::now();
    let path = (r.method().clone(), r.url().to_string());
    if path == (Method::Get, "/health".into()) {
        return reply(r, 200, &json!({"ok": gate.rules().is_some(), "gate": gate.name}));
    }
    let text = match body(&mut r) {
        Ok(t) => t,
        Err(e) => return reply(r, 400, &json!({"error": e})),
    };
    // What a badly written request gets to hear is about its form only, never about a rule.
    let bad = |e: serde_json::Error| json!({"error": format!("not a request this door knows: {e}")});
    let answer = match (path.0, path.1.as_str()) {
        (Method::Post, "/v1/seal") => {
            return match serde_json::from_str::<SealRequest>(&text)
                .map_err(|e| e.to_string())
                .and_then(|s| gate.seal(s.items))
            {
                Ok(items) => reply(r, 200, &json!({"items": items})),
                Err(e) => reply(r, 400, &json!({"error": e})),
            };
        }
        (Method::Post, "/v1/open") => match serde_json::from_str::<OpenRequest>(&text) {
            Ok(ask) => gate.open(ask),
            Err(e) => return reply(r, 400, &bad(e)),
        },
        (Method::Post, "/v1/send") => match serde_json::from_str::<SendRequest>(&text) {
            Ok(ask) => gate.send(ask),
            Err(e) => return reply(r, 400, &bad(e)),
        },
        _ => return reply(r, 404, &json!({"error": "POST /v1/seal, /v1/open or /v1/send"})),
    };
    match answer {
        Answer::Released(items) => reply(r, 200, &json!({"released": true, "items": items})),
        Answer::Sent(status) => reply(r, 200, &json!({"released": true, "status": status})),
        Answer::Refused { reference } => refused(r, came, reference),
    }
}

fn orders(gate: &Gate, mut r: Request) {
    let path = (r.method().clone(), r.url().to_string());
    if path == (Method::Get, "/health".into()) {
        return reply(r, 200, &json!({"gate": gate.name, "public": gate.public()}));
    }
    let done = body(&mut r).and_then(|text| match (path.0, path.1.as_str()) {
        (Method::Post, "/v1/rules") => gate.new_rules(&text).map(|v| json!({"version": v})),
        (Method::Post, "/v1/order") => gate.order(text.trim()),
        _ => Err("POST /v1/rules or /v1/order".into()),
    });
    match done {
        Ok(v) => reply(r, 200, &v),
        Err(e) => reply(r, 400, &json!({"error": e})),
    }
}

/// "127.0.0.1:7811", or "unix:/run/egress-gate/app.sock"
pub fn listen(at: &str) -> Result<Server, String> {
    let fail = |e: Box<dyn std::error::Error + Send + Sync>| format!("{at}: {e}");
    #[cfg(unix)]
    if let Some(path) = at.strip_prefix("unix:") {
        let _ = std::fs::remove_file(path);
        return Server::http_unix(std::path::Path::new(path)).map_err(fail);
    }
    Server::http(at).map_err(fail)
}

fn serve(server: Server, gate: Arc<Gate>, handle: fn(&Gate, Request)) {
    let busy = Arc::new(AtomicUsize::new(0));
    for r in server.incoming_requests() {
        if busy.load(Ordering::Acquire) >= MOST_AT_ONCE {
            reply(r, 503, &json!({"error": "too many requests at once"}));
            continue;
        }
        busy.fetch_add(1, Ordering::AcqRel);
        let (gate, busy) = (gate.clone(), busy.clone());
        std::thread::spawn(move || {
            handle(&gate, r);
            busy.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

/// Fetches the keys of the company's sign-in again and again. A sign-in shows a new key some time before it uses it, so
/// every ten minutes is often enough. While it can't be reached, the last ones stay good for a day.
fn watch_sign_in(gate: &Gate) {
    let (agent, mut from, mut got, mut next) = (agent(), None, Instant::now(), Instant::now());
    loop {
        let url = gate.rules().and_then(|r| r.sign_in.as_ref()?.keys_url.clone());
        if url != from || got.elapsed() > Duration::from_secs(24 * 3600) {
            gate.sign_in_has(vec![]);
            (from, got, next) = (url.clone(), Instant::now(), Instant::now());
        }
        if let Some(url) = url.filter(|_| Instant::now() >= next) {
            let said =
                agent.get(&url).call().and_then(|mut a| a.body_mut().read_to_string()).map_err(|e| e.to_string());
            let wait = match said.and_then(|t| read_key_set(&t).ok_or("that is no list of keys".into())) {
                Ok(keys) => {
                    gate.sign_in_has(keys);
                    got = Instant::now();
                    600
                }
                Err(e) => {
                    eprintln!("could not get the keys of the sign-in from {url}: {e}");
                    10
                }
            };
            next = Instant::now() + Duration::from_secs(wait);
        }
        // Looked at every second: new rules may name another address.
        std::thread::sleep(Duration::from_secs(1));
    }
}

pub fn run(gate: Arc<Gate>, app_door: Server, order_door: Server) {
    let other = gate.clone();
    std::thread::spawn(move || watch_sign_in(&other));
    let other = gate.clone();
    std::thread::spawn(move || serve(order_door, other, orders));
    serve(app_door, gate, app);
}

fn agent() -> ureq::Agent {
    // No redirects: the address in the rules is the only one. No proxy from the surroundings either.
    ureq::Agent::config_builder()
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into()
}

fn post_json(agent: &ureq::Agent, url: &str, token: Option<&str>, v: &Value) -> Result<u16, String> {
    let mut r = agent.post(url).header("content-type", "application/json");
    if let Some(t) = token {
        r = r.header("authorization", format!("Bearer {t}"));
    }
    r.send(v.to_string()).map(|a| a.status().as_u16()).map_err(|e| e.to_string())
}

/// How the gate itself reaches a place outside.
pub fn poster() -> Post {
    let agent = agent();
    Box::new(move |d, v| post_json(&agent, &d.url, d.token.as_deref(), v))
}

/// A reason as others may hear it. Who reads the alerts would otherwise learn which records are the traps.
fn aloud(why: &str) -> String {
    why.split_once(DECOY).map_or(why.into(), |(before, _)| format!("{before}asked for a decoy"))
}

/// Tells the company about refusals, locks and new rules, in the background: a slow listener must not hold up the gate.
/// It says who, why and how many, never which records, and never a value.
pub fn teller(gate: String) -> Tell {
    let (out, queue) = mpsc::sync_channel::<(String, Option<String>, Value)>(1000);
    std::thread::spawn(move || {
        let agent = agent();
        for (url, token, v) in queue {
            if let Err(e) = post_json(&agent, &url, token.as_deref(), &v) {
                eprintln!("could not tell {url}: {e}");
            }
        }
    });
    Box::new(move |rules, event| {
        let Some(a) = &rules.alerts else { return };
        let reasons = |why: &[String]| why.iter().map(|w| aloud(w)).collect::<std::collections::BTreeSet<_>>();
        let v = match event {
            Event::Refused { at, reference, person, why, items, to, can_be_approved, not_listed } => json!({
                "event": "refused", "at": at, "person": person, "why": reasons(why), "reference": reference, "records": items.len(),
                "to": to, "can_be_approved": can_be_approved.is_some(), "not_listed": not_listed}),
            Event::Locked { at, person, why } => {
                json!({"event": "locked", "at": at, "person": person, "why": [aloud(why)]})
            }
            Event::Unlocked { at, person, by } => json!({"event": "unlocked", "at": at, "person": person, "by": by}),
            Event::Approved { at, reference, by, .. } => {
                json!({"event": "approved", "at": at, "reference": reference, "by": by})
            }
            Event::Rules { at, version } => json!({"event": "rules", "at": at, "version": version}),
            _ => return,
        };
        let mut v = v;
        v["gate"] = json!(gate);
        v["company"] = json!(rules.company);
        let _ = out.try_send((a.url.clone(), a.token.clone(), v));
    })
}

/// Keeps the key out of crash files and out of other programs' reach, where the system lets us.
pub fn keep_memory_private() {
    unsafe {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        #[cfg(target_os = "linux")]
        {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE);
        }
        #[cfg(target_os = "macos")]
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
}
