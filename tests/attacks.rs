//! Each test is an attacker who already owns the app. They have the whole database, may send the gate whatever they
//! like, and know every rule. The question is only how much gets out.

mod company;
use company::*;
use egress_gate::crypto::{GateKeys, OwnKey};
use egress_gate::gate::{Answer, Gate};
use egress_gate::{DAY, HOUR, rules};
use serde_json::json;

const MIA: &str = "support1@example.com";
const KIM: &str = "support2@example.com";
const SAM: &str = "lead1@example.com";
const ANA: &str = "lead2@example.com";
const FIN: &str = "finance1@example.com";

fn shop() -> Company {
    Company::new(1500, &[("support", 2), ("lead", 2), ("finance", 1)], "")
}

fn reference(a: Answer) -> String {
    match a {
        Answer::Refused { reference } => reference,
        other => panic!("not refused: {other:?}"),
    }
}

fn is_out(a: &Answer) -> bool {
    !matches!(a, Answer::Refused { .. })
}

#[test]
fn normal_work_goes_through_as_it_was_sealed() {
    let c = shop();
    let Answer::Released(got) = c.open(&c.pass(MIA), c.rows(3..6, &["name", "email"])) else { panic!("refused") };
    assert_eq!(got[0].fields["name"], "Customer Number 3");
    assert_eq!(got[2].fields["email"], "c5@mail.example");
    // The same customers all day long are the same customers.
    for _ in 0..200 {
        assert!(is_out(&c.open(&c.pass(MIA), c.rows(3..6, &["name"]))));
    }
}

#[test]
fn the_database_alone_is_worth_nothing() {
    let c = shop();
    let dump = serde_json::to_string(&c.database).unwrap();
    assert!(!dump.contains("Customer Number") && !dump.contains("mail.example") && !dump.contains("4000 0000"));
    let other = GateKeys::from_secret(&egress_gate::crypto::random());
    for a in &c.database[..200] {
        for (f, v) in &a.fields {
            assert!(other.open(&a.table, &a.record, f, v).is_none());
        }
    }
}

#[test]
fn one_stolen_key_gets_a_days_worth_and_no_more() {
    let c = shop();
    let mut loot = Loot::default();
    // Knows the rules: 25 at once, 80 an hour, 250 a day. Never asks for too much, so is never locked out.
    let mut next = 0;
    for _ in 0..23 {
        let room = (250 - next).min(80);
        for part in (next..next + room).collect::<Vec<_>>().chunks(25) {
            assert!(loot.take(c.open(&c.pass(MIA), c.rows(part.iter().copied(), &["name", "email"]))));
        }
        next += room;
        c.wait(HOUR);
    }
    assert_eq!((loot.records.len(), loot.cards.len()), (250, 0));
    assert!(!loot.take(c.open(&c.pass(MIA), c.rows([next], &["name"]))), "the 251st");
}

#[test]
fn every_key_stolen_still_has_an_end() {
    let c = Company::new(6000, &[("support", 30), ("lead", 2)], "");
    let mut loot = Loot::default();
    let people: Vec<String> = c.keys.keys().cloned().collect();
    let mut next = 0;
    for _hour in 0..24 {
        for p in &people {
            while next + 20 <= 6000 && loot.take(c.open(&c.pass(p), c.rows(next..next + 20, &["name"]))) {
                next += 20;
            }
        }
        c.wait(HOUR - 1);
    }
    assert!(loot.records.len() <= 2000, "{}", loot.records.len());
}

#[test]
fn a_card_number_cannot_be_called_a_name() {
    let c = shop();
    let mut loot = Loot::default();
    let tricks: Vec<Box<dyn Fn(usize) -> egress_gate::gate::Asked>> = vec![
        // the card's ciphertext under the name of a field support may see
        Box::new(|i| {
            let mut a = c.rows([i], &["card"]).remove(0);
            let card = a.fields.remove("card").unwrap();
            a.fields.insert("name".into(), card);
            a
        }),
        // two records' values swapped, so that one allowed record would carry another
        Box::new(|i| {
            let mut a = c.rows([i], &["name"]).remove(0);
            a.fields = c.rows([i + 1], &["name"]).remove(0).fields;
            a
        }),
        // another spelling of the field
        Box::new(|i| {
            let mut a = c.rows([i], &["card"]).remove(0);
            let card = a.fields.remove("card").unwrap();
            a.fields.insert("card ".into(), card);
            a
        }),
        // plainly asking
        Box::new(|i| c.rows([i], &["card"]).remove(0)),
    ];
    for (n, trick) in tricks.iter().enumerate() {
        assert!(!loot.take(c.open(&c.pass(MIA), vec![trick(n)])), "trick {n}");
    }
    assert_eq!(loot.records.len(), 0);
}

#[test]
fn many_at_the_same_moment_get_no_more_than_one_after_the_other() {
    let c = shop();
    let got: usize = std::thread::scope(|s| {
        let all: Vec<_> = (0..16)
            .map(|t| {
                let c = &c;
                s.spawn(move || {
                    let mut n = 0;
                    for k in 0..5 {
                        let from = t * 50 + k * 10;
                        n += if is_out(&c.open(&c.pass(MIA), c.rows(from..from + 10, &["name"]))) { 10 } else { 0 };
                    }
                    n
                })
            })
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    assert_eq!(got, 80, "the limit of an hour");
}

#[test]
fn falling_over_forgets_nothing() {
    let mut c = shop();
    let mut loot = Loot::default();
    for i in 0..30 {
        loot.take(c.open(&c.pass(MIA), c.rows(i * 20..i * 20 + 20, &["name"])));
        c.restart();
    }
    assert_eq!(loot.records.len(), 80);
    assert!(is_out(&c.open(&c.pass(KIM), c.rows([1], &["name"]))), "the others work on");
    c.wait(2 * HOUR);
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows([1], &["name"]))), "and the lock is still there");
}

#[test]
fn asking_too_much_locks_the_person_until_somebody_opens() {
    let c = shop();
    for i in 0..5 {
        assert!(!is_out(&c.open(&c.pass(MIA), c.rows([i], &["card"]))));
    }
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows([1], &["name"]))), "locked out, also for what was allowed");
    c.wait(3 * DAY);
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows([1], &["name"]))), "time doesn't open it");
    assert!(c.order(MIA, "unlock", MIA).is_err() && c.order(KIM, "unlock", MIA).is_err());
    c.order(SAM, "unlock", MIA).unwrap();
    assert!(is_out(&c.open(&c.pass(MIA), c.rows([1], &["name"]))));
}

#[test]
fn touching_a_decoy_locks_at_once() {
    let c = Company::new(300, &[("support", 2)], "[lock]\ndecoys = [\"customers/77\"]\n");
    assert!(is_out(&c.open(&c.pass(MIA), c.rows(0..20, &["name"]))));
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows(70..90, &["name"]))));
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows([1], &["name"]))));
    assert!(is_out(&c.open(&c.pass(KIM), c.rows([1], &["name"]))));
}

#[test]
fn a_second_person_says_yes_to_one_thing_only() {
    let c = shop();
    let big = || c.rows(100..140, &["name"]);
    let wait = reference(c.open(&c.pass(MIA), big()));
    assert!(c.order(MIA, "approve", &wait).is_err(), "oneself");
    assert!(c.order(KIM, "approve", &wait).is_err(), "somebody who may not");
    assert_eq!(c.order(SAM, "look", &wait).unwrap()["records"], 40);
    c.order(SAM, "approve", &wait).unwrap();
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows(200..240, &["name"]))), "others than the ones agreed on");
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows(100..140, &["name", "email"]))), "more of each");
    assert!(!is_out(&c.open(&c.pass(KIM), big())), "another person");
    assert!(is_out(&c.open(&c.pass(MIA), big())));
    assert!(!is_out(&c.open(&c.pass(MIA), big())), "a yes is good once");
    // What no limit but a rule forbids can't be agreed to.
    let card = reference(c.open(&c.pass(KIM), c.rows([5], &["card"])));
    assert!(c.order(SAM, "approve", &card).is_err());
    // A lead can't approve their own either, another lead can.
    let own = reference(c.open(&c.pass(SAM), c.rows(0..60, &["name"])));
    assert!(c.order(SAM, "approve", &own).is_err());
    assert!(c.order(ANA, "approve", &own).is_ok());
}

#[test]
fn a_yes_lifts_the_persons_limits_and_nothing_else() {
    let c = shop();
    let big = || c.rows(100..140, &["name"]);
    let wait = reference(c.open(&c.pass(MIA), big()));
    c.order(SAM, "approve", &wait).unwrap();
    for i in 0..5 {
        c.open(&c.pass(MIA), c.rows([i], &["card"]));
    }
    assert!(!is_out(&c.open(&c.pass(MIA), big())), "locked out after the yes");
    // More than everybody together may have in an hour: no second person can agree to that.
    let all = reference(c.open(&c.pass(KIM), c.rows(0..900, &["name"])));
    assert!(c.order(SAM, "approve", &all).is_err());
    let mut c = shop();
    c.rules(&format!(
        "{}{}",
        RULES.replace("per_hour = 800\nper_day = 2000", "per_hour = 800\nper_day = 900"),
        c.named()
    ));
    let most = reference(c.open(&c.pass(MIA), c.rows(0..600, &["name"])));
    c.order(SAM, "approve", &most).unwrap();
    assert!(is_out(&c.open(&c.pass(MIA), c.rows(0..600, &["name"]))));
    c.wait(HOUR);
    let more = reference(c.open(&c.pass(MIA), c.rows(600..1000, &["name"])));
    assert!(c.order(SAM, "approve", &more).is_err(), "1000 in a day, 900 for everyone");
    // Agreed to, but meanwhile the others used up what everybody may have: the limit for everyone still stands.
    let c = Company::new(1500, &[("support", 12), ("lead", 1)], "");
    let wait = reference(c.open(&c.pass(MIA), c.rows(1400..1440, &["name"])));
    c.order(SAM, "approve", &wait).unwrap();
    for i in 0..40 {
        assert!(is_out(
            &c.open(&c.pass(&format!("support{}@example.com", 3 + i / 4)), c.rows(i * 20..i * 20 + 20, &["name"]))
        ));
    }
    assert!(!is_out(&c.open(&c.pass(MIA), c.rows(1400..1440, &["name"]))));
}

#[test]
fn an_old_yes_is_worth_nothing() {
    let c = shop();
    let big = || c.rows(100..140, &["name"]);
    let wait = reference(c.open(&c.pass(MIA), big()));
    c.order(SAM, "approve", &wait).unwrap();
    c.wait(HOUR + 1);
    assert!(!is_out(&c.open(&c.pass(MIA), big())));
}

#[test]
fn an_order_is_good_once_and_for_this_gate() {
    let c = shop();
    let wait = reference(c.open(&c.pass(MIA), c.rows(100..140, &["name"])));
    let give = |gate: &str, at| egress_gate::gate::give_order(&c.keys[SAM], SAM, gate, "approve", &wait, at).unwrap();
    assert!(c.gate.order(&give("another", c.now())).is_err());
    assert!(c.gate.order(&give(&c.gate.name, c.now() - HOUR)).is_err());
    let signed = give(&c.gate.name, c.now());
    assert!(c.gate.order(&signed).is_ok());
    assert!(c.gate.order(&signed).is_err());
    // An unlock somebody kept must not open the next lock.
    let lock = || (0..5).for_each(|i| drop(c.open(&c.pass(KIM), c.rows([i], &["card"]))));
    lock();
    let unlock = egress_gate::gate::give_order(&c.keys[SAM], SAM, &c.gate.name, "unlock", KIM, c.now()).unwrap();
    assert!(c.gate.order(&unlock).is_ok());
    lock();
    assert!(c.gate.order(&unlock).unwrap_err().contains("used already"));
    // A pass is no order, and an order is no pass.
    assert!(c.gate.order(&c.pass(SAM)).is_err());
    assert!(!is_out(&c.open(&signed, c.rows([1], &["name"]))));
}

#[test]
fn only_the_owner_makes_rules_and_old_ones_stay_gone() {
    let mut c = shop();
    let old = rules::seal(RULES, &c.public, &c.owner, 2).unwrap();
    let mine = RULES
        .replace("per_day = 250", "per_day = 20000")
        .replace("everyone_per_day = 2000", "everyone_per_day = 20000");
    assert!(c.gate.new_rules(&rules::seal(&mine, &c.public, &OwnKey::new(), 99).unwrap()).is_err(), "another owner");
    let (other_dir, owner) = (folder("other"), OwnKey::new());
    let other = egress_gate::gate::init(&other_dir, owner.public()).unwrap();
    assert!(c.gate.new_rules(&rules::seal(&mine, &other, &c.owner, 99).unwrap()).is_err(), "for another gate");
    std::fs::remove_dir_all(other_dir).unwrap();
    c.rules(RULES);
    c.rules(RULES);
    assert!(c.gate.new_rules(&old).is_err(), "an older version");
    // Put in the gate's own folder by hand, it doesn't start with them either.
    std::fs::write(c.dir.join("rules.sealed"), &old).unwrap();
    let dir = c.dir.clone();
    let kept = folder("kept");
    std::fs::create_dir(&kept).unwrap();
    for f in ["gate.key", "owner.pub", "journal", "rules.sealed"] {
        std::fs::copy(dir.join(f), kept.join(f)).unwrap();
    }
    let again = Gate::open_folder(&kept, Box::new(|| MORNING), Box::new(|_, _| Ok(200)), Box::new(|_, _| {}));
    assert!(again.err().unwrap().contains("old rules don't come back"));
    std::fs::remove_file(kept.join("journal")).unwrap();
    let again = Gate::open_folder(&kept, Box::new(|| MORNING), Box::new(|_, _| Ok(200)), Box::new(|_, _| {}));
    assert!(again.err().unwrap().contains("start again from zero"));
    std::fs::remove_dir_all(kept).unwrap();
}

#[test]
fn an_agents_pass_carries_less_than_the_person() {
    let c = shop();
    let mut claims = c.claims(MIA);
    claims.at_most = Some(3);
    claims.only = Some(vec!["customers.name".into()]);
    let pass = c.keys[MIA].sign(&claims).unwrap();
    assert!(!is_out(&c.open(&pass, c.rows([1], &["email"]))));
    assert!(is_out(&c.open(&pass, c.rows(1..4, &["name"]))));
    assert!(!is_out(&c.open(&pass, c.rows([4], &["name"]))), "the fourth");
    // A pass can't give more than the person has.
    let mut claims = c.claims(KIM);
    claims.at_most = Some(100_000);
    claims.only = Some(vec!["customers.*".into()]);
    assert!(!is_out(&c.open(&c.keys[KIM].sign(&claims).unwrap(), c.rows([1], &["card"]))));
}

#[test]
fn after_outside_text_everything_is_narrower() {
    let c = shop();
    let ask = |n: std::ops::Range<usize>| {
        let items = c.rows(n, &["name"]);
        is_out(&c.gate.open(egress_gate::gate::OpenRequest { pass: c.pass(MIA), items, after_outside_text: true }))
    };
    assert!(ask(0..2) && !ask(2..5));
    assert!((1..5).all(|i| ask(i * 2..i * 2 + 2)));
    assert!(!ask(20..21), "the eleventh");
}

fn employee(c: &Company, i: usize) -> egress_gate::gate::Asked {
    let fields = [("iban".to_string(), format!("DE00 TEST {i}")), ("name".to_string(), format!("Employee {i}"))];
    let a = egress_gate::gate::Asked { table: "employees".into(), record: i.to_string(), fields: fields.into() };
    c.gate.seal(vec![a]).unwrap().remove(0)
}

#[test]
fn the_gate_sends_and_the_app_never_sees() {
    let c = shop();
    let pass = c.pass(FIN);
    let body = json!({"to": "{{employees/7/iban}}", "amount": 1200, "note": "January, {{employees/7/name}}"});
    assert_eq!(c.send(&pass, "payroll", vec![employee(&c, 7)], body.clone()), Answer::Sent(200));
    let (url, got) = c.arrived.lock().unwrap()[0].clone();
    assert_eq!(url, "https://payroll.example.com/pay");
    assert_eq!(got, json!({"to": "DE00 TEST 7", "amount": 1200, "note": "January, Employee 7"}));
    assert!(!is_out(&c.open(&pass, vec![employee(&c, 7)])), "finance may send it, not see it");
    let n = || c.arrived.lock().unwrap().len();
    for (why, pass, to, items, body) in [
        ("a place nobody wrote down", FIN, "https://evil.example", vec![employee(&c, 7)], body.clone()),
        ("a value not asked for", FIN, "payroll", vec![employee(&c, 7)], json!("{{employees/8/iban}}")),
        ("a field the place may not have", FIN, "payroll", c.rows([1], &["card"]), json!("{{customers/1/card}}")),
    ] {
        assert!(!is_out(&c.send(&c.pass(pass), to, items, body)), "{why}");
    }
    c.order(SAM, "unlock", FIN).ok();
    assert!(!is_out(&c.send(&c.pass(MIA), "payroll", vec![employee(&c, 7)], body)), "a role that may not send");
    assert_eq!(n(), 1, "nothing else ever went out");
}

#[test]
fn the_apps_own_words_are_looked_at() {
    let c = shop();
    let say = |v| is_out(&c.send(&c.pass(FIN), "payroll", vec![], v));
    assert!(say(json!({"note": "salaries for January"})));
    assert!(!say(json!({"a": "4111", "b": "1111", "c": "1111", "d": "1111"})), "a card number in four fields");
    assert!(!say(json!({"note": "about project falcon"})));
    c.order(SAM, "unlock", FIN).ok();
    assert!(!say(json!({"note": "x ".repeat(3000)})), "more than 4 KB");
}

#[test]
fn rules_that_only_watch_stop_nothing_and_write_it_down() {
    let mut c = shop();
    let text = format!("watch_only = true\n{RULES}{}", c.named());
    c.rules(&text);
    assert!(is_out(&c.open(&c.pass(MIA), c.rows(0..500, &["name", "card"]))));
    assert!(!is_out(&c.open("no pass", c.rows([1], &["name"]))), "but a stranger stays a stranger");
    let mut said = vec![];
    egress_gate::journal::Journal::read(
        &c.dir.join("journal"),
        &egress_gate::gate::read_key(&c.dir.join("gate.key")).unwrap(),
        |e| {
            if let egress_gate::state::Event::Released { would_refuse, .. } = e {
                said.extend(would_refuse)
            }
        },
    )
    .unwrap();
    assert!(
        said.iter().any(|w| w.contains("may not see customers.card")) && said.iter().any(|w| w.contains("at once"))
    );
}
