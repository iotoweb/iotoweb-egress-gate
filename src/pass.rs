//! Who is asking. A pass is a signed token (a JWT) the app hands over but can't make: signed by the person's own key, or
//! by the company's sign-in. It can carry less than the person may do (an AI agent's pass should), never more.

use crate::crypto::{self, PublicKey};
use crate::rules::Rules;
use crate::{HOUR, Time};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A clock may be this many seconds ahead of ours.
const AHEAD: Time = 60;
/// Who signed: this word for a person's own key, otherwise the company's sign-in.
pub const SELF: &str = "self";
/// What a signed statement is for. An order somebody signed must not work as their pass, nor the other way round.
pub const PASS: &str = "pass";

/// What a person's own key signs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Always "pass"
    pub what: String,
    pub iss: String,
    pub sub: String,
    /// The gate this is for
    pub aud: String,
    pub iat: Time,
    pub exp: Time,
    pub jti: String,
    /// The most records this pass may open in all its life
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_most: Option<usize>,
    /// Only these, of what the person may see: "customers.name"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct Who {
    pub person: String,
    pub role: String,
    pub pass: String,
    pub at_most: Option<usize>,
    pub only: Option<Vec<String>>,
}

impl Who {
    pub fn pass_allows(&self, table: &str, field: &str) -> bool {
        let all = || [format!("{table}.{field}"), format!("{table}.*")];
        self.only.as_ref().is_none_or(|only| all().iter().any(|x| only.contains(x)))
    }
}

fn says<'a>(v: &'a Value, claim: &str) -> Option<&'a str> {
    v.get(claim)?.as_str().filter(|s| !s.is_empty() && s.len() <= 256)
}

/// `aud` is one name or a list of them.
fn is_for(v: &Value, audience: &str) -> bool {
    match v.get("aud") {
        Some(Value::String(s)) => s == audience,
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(audience)),
        _ => false,
    }
}

/// Lives now, not longer than the rules allow. A token without its times is none.
fn alive(v: &Value, rules: &Rules, now: Time) -> bool {
    let at = |c: &str| v.get(c).and_then(Value::as_i64);
    let (Some(made), Some(ends)) = (at("iat"), at("exp")) else { return false };
    let starts = at("nbf").unwrap_or(made);
    made <= now + AHEAD
        && starts <= now + AHEAD
        && ends > now
        && ends.saturating_sub(made) <= rules.lock.pass_hours * HOUR
}

/// The person behind a pass, or `None`. Why not is nobody's business but the journal's.
/// `fetched`: the keys the company's sign-in publishes at the moment.
pub fn check(signed: &str, rules: &Rules, fetched: &[PublicKey], gate: &str, now: Time) -> Option<Who> {
    if signed.len() > 16 * 1024 {
        return None;
    }
    let claimed: Value = crypto::unchecked(signed)?;
    if says(&claimed, "iss")? == SELF {
        let person = says(&claimed, "sub")?;
        let known = rules.person.get(person)?;
        let v: Value = PublicKey::read(known.key.as_deref()?).ok()?.check(signed)?;
        if says(&v, "what")? != PASS || !alive(&v, rules, now) || !is_for(&v, gate) {
            return None;
        }
        let c: Claims = serde_json::from_value(v).ok()?;
        return Some(Who { person: c.sub, role: known.role.clone(), pass: c.jti, at_most: c.at_most, only: c.only });
    }
    let s = rules.sign_in.as_ref()?;
    let written = || s.keys.iter().find_map(|k| PublicKey::read(k).ok()?.check(signed));
    let v: Value = fetched.iter().filter(|_| s.keys_url.is_some()).find_map(|k| k.check(signed)).or_else(written)?;
    if says(&v, "iss")? != s.issuer || !is_for(&v, &s.audience) || !alive(&v, rules, now) {
        return None;
    }
    // An address somebody typed in but never proved is not who they are.
    if s.person_claim == "email" && v.get("email_verified") == Some(&Value::Bool(false)) {
        return None;
    }
    let person = says(&v, &s.person_claim)?.to_string();
    let by_group = || {
        let claim = v.get(s.role_claim.as_deref()?)?;
        let groups: Vec<&str> = match claim {
            Value::String(g) => vec![g],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        s.roles.iter().find(|(g, _)| groups.contains(&g.as_str())).map(|(_, r)| r.clone())
    };
    let role = match rules.person.get(&person) {
        // Whoever has a key of their own uses it: the sign-in would be a weaker way around it.
        Some(p) if p.key.is_some() => return None,
        Some(p) => p.role.clone(),
        None => by_group()?,
    };
    let pass =
        says(&v, "jti").map(str::to_string).unwrap_or_else(|| crypto::hex(&crypto::sha256(signed.as_bytes())[..16]));
    Some(Who { person, role, pass, at_most: None, only: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::OwnKey;
    use crate::rules::tests::SAMPLE;
    use serde_json::json;

    const NOW: Time = 1_800_000_000;

    fn with_keys(mia: &OwnKey, company: &OwnKey) -> Rules {
        let mut r = Rules::read(SAMPLE).unwrap();
        r.person.get_mut("mia@example.com").unwrap().key = Some(mia.public().into());
        r.person.insert("kim@example.com".into(), crate::rules::Person { role: "lead".into(), key: None });
        r.sign_in = Some(
            toml::from_str(&format!(
                "issuer='https://login.example.com'\naudience='shop'\nkeys=['{}']\nrole_claim='groups'\nroles={{'g-sup'='support'}}",
                company.public()
            ))
            .unwrap(),
        );
        r
    }

    #[test]
    fn only_the_persons_own_key_makes_their_pass() {
        let (mia, company, thief) = (OwnKey::new(), OwnKey::new(), OwnKey::new());
        let rules = with_keys(&mia, &company);
        let good =
            json!({"what":"pass","iss":"self","sub":"mia@example.com","aud":"g1","iat":NOW,"exp":NOW+HOUR,"jti":"a"});
        let ask = |k: &OwnKey, v: &Value| check(&k.sign(v).unwrap(), &rules, &[], "g1", NOW).map(|w| w.role);
        let but = |change: Value| {
            let mut v = good.clone();
            for (k, x) in change.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        assert_eq!(ask(&mia, &good).as_deref(), Some("support"));
        assert_eq!(ask(&thief, &good), None, "another key");
        assert_eq!(ask(&company, &good), None, "the sign-in's key can't speak as a person's own");
        for (why, v) in [
            ("an order", but(json!({"what": "order"}))),
            ("over", but(json!({"exp": NOW}))),
            ("for a day and a half", but(json!({"exp": NOW + 36 * HOUR}))),
            ("from tomorrow", but(json!({"iat": NOW + 20 * HOUR, "exp": NOW + 21 * HOUR}))),
            ("not yet", but(json!({"nbf": NOW + HOUR}))),
            ("another gate", but(json!({"aud": "g2"}))),
            ("nobody", but(json!({"sub": "eve@example.com"}))),
            ("somebody else", but(json!({"sub": "sam@example.com"}))),
            ("no end", but(json!({"exp": null}))),
            ("an end that overflows", but(json!({"exp": i64::MAX, "iat": i64::MIN}))),
        ] {
            assert_eq!(ask(&mia, &v), None, "{why}");
        }
    }

    /// What Google, Microsoft and Okta sign with: RSA, its public half in a list at an address of theirs.
    #[test]
    fn published_keys_are_used_as_they_are_now() {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::KeyPair;
        use base64::{Engine as _, engine::general_purpose as b64};
        let make = || {
            let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
            let der = b64::STANDARD.encode(AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).unwrap().as_ref());
            let pem = format!("-----BEGIN PRIVATE KEY-----\n{der}\n-----END PRIVATE KEY-----\n");
            let part = |v: &[u8]| b64::URL_SAFE_NO_PAD.encode(v);
            let public = pair.public_key();
            let n = part(public.modulus().big_endian_without_leading_zero());
            let e = part(public.exponent().big_endian_without_leading_zero());
            (pem, json!({"kty": "RSA", "use": "sig", "kid": n[..6], "n": n, "e": e}))
        };
        let ((old, old_public), (new, new_public)) = (make(), make());
        let mut rules = Rules::read(SAMPLE).unwrap();
        let text = "issuer='https://login.example.com'\naudience='shop'\nkeys_url='https://login.example.com/keys'\nrole_claim='g'\nroles={'s'='support'}";
        rules.sign_in = Some(toml::from_str(text).unwrap());
        let token = json!({"iss":"https://login.example.com","aud":"shop","iat":NOW,"exp":NOW+HOUR,"email":"lee@example.com","g":"s"});
        let ask = |pem: &str, keys: &[PublicKey]| {
            let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
            let signed =
                jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &token, &key).unwrap();
            check(&signed, &rules, keys, "g1", NOW).is_some()
        };
        let list = |k: &[&Value]| crypto::read_key_set(&json!({"keys": k}).to_string()).unwrap();
        assert!(ask(&old, &list(&[&old_public])) && !ask(&new, &list(&[&old_public])));
        assert!(ask(&new, &list(&[&json!({"kty": "new kind"}), &new_public])) && !ask(&old, &list(&[&new_public])));
        assert!(!ask(&old, &[]));
        assert_eq!(list(&[&json!({"kty": "oct", "k": "c2VjcmV0"})]).len(), 0, "a shared secret is no public key");
        assert!(crypto::read_key_set("<html>").is_none());
    }

    #[test]
    fn the_companys_sign_in_vouches_for_everybody_else() {
        let (mia, company) = (OwnKey::new(), OwnKey::new());
        let rules = with_keys(&mia, &company);
        let token = |change: Value| {
            let mut v = json!({"iss":"https://login.example.com","aud":["shop","other"],"iat":NOW,"exp":NOW+HOUR,
                "email":"lee@example.com","groups":["all","g-sup"]});
            for (k, x) in change.as_object().unwrap() {
                v[k] = x.clone();
            }
            v
        };
        let ask =
            |k: &OwnKey, v: Value| check(&k.sign(&v).unwrap(), &rules, &[], "g1", NOW).map(|w| (w.person, w.role));
        assert_eq!(ask(&company, token(json!({}))), Some(("lee@example.com".into(), "support".into())));
        assert_eq!(ask(&company, token(json!({"email": "kim@example.com"}))).unwrap().1, "lead", "named in the rules");
        assert_eq!(ask(&company, token(json!({"email": "mia@example.com"}))), None, "has a key of their own");
        assert_eq!(ask(&company, token(json!({"groups": ["all"]}))), None, "no role");
        assert_eq!(ask(&company, token(json!({"aud": "another app"}))), None);
        assert_eq!(ask(&company, token(json!({"iss": "https://evil.example"}))), None);
        assert_eq!(ask(&company, token(json!({"email_verified": false}))), None);
        assert_eq!(ask(&mia, token(json!({}))), None, "a person can't vouch for others");
    }
}
