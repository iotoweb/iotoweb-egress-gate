# Setting up the gate

Four steps, and nothing is stopped until the last one.

## 1. Two computers, two keys

**On your own computer** (the owner's: whoever decides what may leave):

```
egress-gate key owner.key
```

It prints a line that begins with `ed25519:`. The file `owner.key` stays with you. Who has it can change the rules.

**On the gate's computer.** Not the one your app runs on: who takes over the app would own the gate too.

```
egress-gate init /var/lib/egress-gate --owner ed25519:…
```

It makes two keys in that folder. Copy `gate.pub` to your own computer: the rules are encrypted for it, and it is no secret.
Move `gate.key` to where you keep secrets and keep a copy somewhere safe. **Without it nothing can ever be opened again**, and
with it and your database everything can.

## 2. Write the rules, and only watch

The form in [iotoWeb](https://iotoweb.com) (Cyber Deck → Egress gate) writes them with you and gives you `rules.toml.age`, which
is locked with a password you choose. It works in your browser and sends nothing you enter.

Or write them by hand: copy [rules.example.toml](../rules.example.toml), put in your tables, people and sign-in, and add this
line near the top:

```toml
watch_only = true
```

Then, on your own computer:

```
egress-gate check rules.toml.age
egress-gate seal rules.toml.age --key owner.key --gate gate.pub --out rules.sealed
```

Both ask for the password, and both take a plain `rules.toml` as well. `seal` says the name of the gate it encrypted for. It
has to be the one your gate says when it starts: with somebody else's `gate.pub` in its place, they could read your rules.

`check` says in plain words what you wrote. Read it, it is short. Copy `rules.sealed` into the gate's folder and start it:

```
egress-gate run /var/lib/egress-gate --key /run/secrets/gate.key --app 10.0.0.5:7811 --orders 127.0.0.1:7812
```

There are two doors. Your app uses `--app`, which can also be a socket (`unix:/run/egress-gate/app.sock`). `--orders` is for
people who change rules, approve and unlock: **your app's computer must not reach it.** The gate speaks plain HTTP, so
between two computers put it in a private network or behind TLS.

### Your own copy of the rules

`rules.sealed` opens at your gate and nowhere else, not even for you, so keep the file you made it from. In the open it tells
whoever finds it how much they can take unnoticed and which records are decoys. Keep it locked, or in your password manager,
and never next to your app.

`rules.toml.age` is a normal [age](https://age-encryption.org) file with a password. The form opens it again, and so does the
`age` program, without us:

```
age -d -o rules.toml rules.toml.age       # to change it by hand
age -p -o rules.toml.age rules.toml       # and back; then delete rules.toml
```

Nobody can reset a lost password. The gate goes on with the rules it has, and you write a new file. In a script,
hand the password in as a line: `printf %s "$PASSWORD" | egress-gate check rules.toml.age`.

### Who is asking?

Most companies let their sign-in speak for people. Your app gets a signed token from it anyway, and hands it to the gate:

```toml
[sign_in]
issuer = "https://login.example.com"
audience = "your-app"
keys_url = "https://login.example.com/.well-known/jwks.json"
role_claim = "groups"

[sign_in.roles]
"support-team" = "support"
```

You find `issuer` and `keys_url` (there called `jwks_uri`) at your sign-in's address followed by
`/.well-known/openid-configuration`. The gate fetches the keys every ten minutes, because most sign-ins change them every
few weeks. People are known by the token's `email`. **With Microsoft, set `person_claim = "oid"`:** nobody checks the
e-mail address in its tokens, so it proves nothing.

People who may see a lot, and everybody who may approve, should have a key of their own instead: made in the browser
([person-key.mjs](../clients/person-key.mjs)) or with `egress-gate key`. Once a person has one, the sign-in alone no longer
speaks for them.

## 3. Encrypt what you have

Run through a table once: read a row, `seal` its fields, write back what you get. The gate binds the table, the record's
number and the field's name into each value, so use the names and numbers you will ask with later. Afterwards delete the old
values, also from backups, and change the two places in your app where the data is stored and shown.

## 4. Set the limits, and close it

After two to four weeks:

```
egress-gate report /var/lib/egress-gate --key /run/secrets/gate.key
```

shows each role's usual and busiest day. One and a half times the busiest day is a good limit. Then:

- take out `watch_only`, seal the rules again and hand them over: `egress-gate rules rules.sealed`
- put in **decoys**: made-up records that look like real ones and that no screen ever shows, about one for every hundred.
  List them in `[lock]`. They are what stops a patient thief
- have alerts sent to somewhere people look: `[alerts] url = "https://…"`. They say who, why and how many, never which
  records
- let the app's computer reach only what it needs. The gate guards the encrypted values, not your network

## Day to day

| | |
| --- | --- |
| Somebody needs more than their limit | They give a colleague who may approve the reference from the refusal. `egress-gate look REFERENCE …` shows what it was, `approve` lets exactly that through, once, within the hour |
| Somebody is locked out | `egress-gate log` says why. If it was a mistake: `egress-gate unlock PERSON …` |
| Somebody leaves | Take them out of the rules, seal, hand over. Their pass stops working at once |
| Something happened | `egress-gate log` lists every record that left, when, and with whose pass |
| The gate was made by version 0.1 | Start it once with this version. It writes `gate.pub` into its folder and stops, because the old rules don't open any more. Seal your rules for that file, put `rules.sealed` into the folder and start it again. Data, journal and `gate.key` stay as they are |
| Backup | The folder and, separately, `gate.key`. A copy of the folder alone tells nobody anything |

The journal grows by about 60 MB for 100,000 answers with three records each, and the gate reads it at the start (200,000
answers: 1.5 seconds). If it is missing the gate refuses to start, because every limit would begin again at zero.
