# iotoWeb Egress Gate

**Breaking in is cheap. Getting the data out shouldn't be.**

![Left: the gate opens when your rules and the person's own key agree. Right: a thief holds the whole database and a stolen sign-in, and is locked in with the decoys.](docs/gate.jpg)

Most break-ins end the same way: somebody takes over the app, and with the app comes everything in its database. This is a
small program that stands between the two. Your data lies in your own database **encrypted, field by field**, and only the
gate holds the key. An app that needs a value asks the gate, and **rules your company writes itself** decide: who may see
what, how much of it in an hour and a day, and where it may be sent.

The gate never believes the app. It opens the values itself, so a card number can't be called a name, and it counts them
itself, so 500 records can't be called five.

One program of a few megabytes, for Linux and macOS. No cloud service, no AI that decides, nothing that calls home.

## What a thief gets

We built a made-up company with 20,000 customers, and gave an attacker the worst day we could think of: **they own the app,
have a copy of the whole database, and know every limit in the rules.** Then we counted what they could read.

<!-- attack -->
| The attacker also has | Customers read in 1 day | in 30 days | in 30 days, with 200 decoys |
| --- | ---: | ---: | ---: |
| nothing | 0 | 0 | 0 |
| one person's key | 250 | 7,500 | **50** |
| the keys of everybody who may see customers | 2,000 | 20,000 | **3,800** |
| card numbers, with the key of one who may see them | 20 | 600 | **60** |

Decoys are luck, so their numbers are the middle of 200 tries. In 1 of 20 the thief got more: over 275 with one key, over 4,860 with everybody's. With only 20 decoys, one person's key was worth 605.
<!-- /attack -->

Without the gate every line would say 20,000 on the first day.

Two things in this table are not pretty, and you should know them:

- **Slow theft works until somebody notices.** Who stays under the limits takes a little every day. Decoys change that:
  made-up customers nobody has a reason to open. A thief can't tell them from real ones, and touching one locks them out.
- **An app that is taken over sees the pass of everybody who uses it.** Plan with the line that says *everybody*, and set
  the limit for all people together to what a busy day really needs.

Run it yourself. It takes three to four minutes, and writes every number to `results/attack.json`:

```
cargo run --release --example attack
```

## How you use it

The gate has no screens of its own. One person writes the rules, a developer connects the app once, and everybody else works
as before.

| Who | Once | Day to day |
| --- | --- | --- |
| **The owner**, who decides what may leave | Makes a key, writes the rules in one file and signs it | Changes the rules when the company changes |
| **A developer** | Puts the gate on a computer of its own, encrypts the data that is already there, and changes the places where the app stores it and shows it | Nothing |
| **Everybody who works with the app** | Nothing | Signs in and works as before. Who asks for too much sees "Not released" and a reference |
| **A colleague who may approve** | Makes a key of their own | Looks up what a reference asked for and says yes to it, or unlocks somebody, with one command each |
| **Whoever looks after security** | Says where alerts go | Reads who was refused or locked out, and why |

**From the first rule to the closed gate:**

1. **Write.** Fill in the form in [iotoWeb](https://iotoweb.com) (Cyber Deck → Egress gate), which works in your browser and
   sends nothing you enter, or copy [rules.example.toml](rules.example.toml) and put in your own tables, roles and numbers.
2. **Check.** `egress-gate check rules.toml` says in plain words what you wrote. For the example, among other lines:

   ```
   support
     sees      customers.name, customers.email, tickets.text
     at most   25 records at once, 80 an hour, 250 a day
     only      07:00-19:00 UTC

   The worst day: somebody has taken over the whole app, and steals one person's sign-in.
     support: at most 250 records in 24 hours
     Everybody's sign-in stolen at once: at most 2000 records in 24 hours
   ```

3. **Seal.** `egress-gate seal` signs the file with your key and encrypts it for your gate. The gate takes no other rules.
   Your own copy stays under a password ([how](docs/SET_UP.md#your-own-copy-of-the-rules)).
4. **Watch for two to four weeks.** With `watch_only = true` nobody is stopped for asking too much. `egress-gate report`
   shows each role's busiest day; one and a half times that is a good limit.
5. **Close it.** Take the line out, seal again, and hand the file over with `egress-gate rules`. Every later change goes the
   same way, while the gate runs.

Every step with its commands: **[docs/SET_UP.md](docs/SET_UP.md)**.

**Where it fits:** people look at customers, patients, employees or orders one screen at a time. **Where it doesn't:** reports
that read a whole table, and searching by the protected fields. Encrypt the fields that would hurt if they got out, and leave
the rest as it is: it costs nothing there.

## What it costs

<!-- cost -->
People don't notice it: a page that takes 200 ms takes 201 to 205 ms. That holds when the app asks once for everything on the page.

|  | Linux server | Mac |
| --- | ---: | ---: |
| Show one record | 0.7 ms | 4.0 ms |
| Show a list of 25 | 1.3 ms | 4.9 ms |
| Show a list of 100 | 2.7 ms | 5.9 ms |
| Store one record | 0.4 ms | 0.1 ms |
| Processor time for a list of 25 | 0.8 ms | 1.2 ms |
| Records encrypted in a second, when you begin | 54,200 | 65,400 |
| Memory at the start | 7 MB | 5 MB |
| Memory after 20,000 records in a day | 18 MB | 22 MB |

- **A slow disk makes it slower.** Before anything leaves, the gate waits until its journal is safely on the disk. That is most
  of the Mac's time. On a disk that takes 5 ms to confirm a write, plan 5 ms more for a page. The way between your app's computer and the gate's comes on top.
- **Many at once:** with 64 asking in the same moment, the Mac gives 1,200 answers a second.
- **Space:** a name of 21 characters is stored as 101, a text of 2,000 as 2,747. The journal grows by about
  60 MB for 100,000 answers with three records each.
- **A refusal takes about 117 ms, on purpose.** It waits 100 ms and a little more by chance, so its time doesn't say why.
- **Fields you don't encrypt cost nothing.** The app reads them from its database as before.

Measured with the real program over HTTP, a new connection for each request, a name and an e-mail address in each record. The Linux server is the free one
[GitHub runs our tests on](https://github.com/iotoweb/iotoweb-egress-gate/actions/runs/53103255256) (4 processors), the slower of the two kinds we got. Measure yours in ten seconds: `cargo build --release && python3 scripts/overhead.py`.
<!-- /cost -->

## Does it stand in the way?

Limits are only worth something if people can work with them. So the gate can first **only watch** (`watch_only = true`), and
`egress-gate report` then says how much people really use.

We tried that advice on real work: the maintainers of three large public projects, answering issues for 98 days. The first
28 days only watched. Then the limits were set to one and a half times the busiest day seen, and the other 70 days went
through the gate.

<!-- work -->
| Project | People | Working days | Days with a stop |
| --- | ---: | ---: | ---: |
| flutter/flutter | 26 | 361 | 0 |
| godotengine/godot | 33 | 578 | 0 |
| microsoft/vscode | 61 | 547 | 10 |

That is 10 of 1,486 days (0.7%). On 5 of them somebody sent mass replies, ten or more in a minute. The other 5 were very long days, or the day after one: real work, and with the gate that person would have had to ask a colleague for a yes. Answering an issue isn't the same as opening a customer, but it is how real people's days go.
<!-- /work -->

## Try it

You need [Rust](https://rustup.rs) and Python 3.

```
git clone https://github.com/iotoweb/iotoweb-egress-gate
cd iotoweb-egress-gate
cargo build --release
python3 examples/shop.py
```

It sets up a small shop, lets somebody from support look up a customer, and then lets a thief take over everything but the
gate. It takes a second, and ends with what the owner finds in the log.

## How it works

![The app and its database hold only encrypted values. The gate checks who signed the pass, opens the values itself, counts them, lets your sealed rules decide, writes it down and then answers.](docs/how-it-works.svg)

**Your rules are one file you can read.** This is the part about the support team, from
[rules.example.toml](rules.example.toml):

```toml
[role.support]
may_see = ["customers.name", "customers.email", "tickets.text"]
at_once = 25
per_hour = 80
per_day = 250
hours_utc = "07:00-19:00"
```

`egress-gate check rules.toml` says in plain words what you wrote, and how much could leave on the worst day. A word it
doesn't know is an error: a rule with a typing mistake must never become an open door.

**Nobody else gets to read them.** You sign the rules on your own computer and encrypt them for your one gate. What lies on
the server is unreadable without the gate's key, older rules can't be brought back, and a refusal never says why. An
attacker who tries things out to learn your limits is locked out after a few tries.

**Your app needs two calls.** One when it stores something, one when somebody needs to see it
([Python](clients/egress_gate.py), [JavaScript](clients/egress-gate.mjs), or plain HTTP):

```python
row = gate.seal("customers", "42", {"name": "Ada", "card": "4111 …"})     # store what comes back
gate.open(pass_, "customers", "42", {"name": row["name"]})["name"]        # "Ada", or NotReleased
```

`pass_` is the token your company's sign-in already gives the person (Google, Microsoft, Okta, …), or one from a key in
their own browser ([person-key.mjs](clients/person-key.mjs)). The app can hand it over, but not make one.

**Places outside get data without the app seeing it.** The app writes `{"to": "{{employees/7/iban}}"}`, the gate puts the
value in and sends it, to an address that only your rules can name.

**AI agents get less than the person they work for.** An agent's pass can say "at most 10 records, only names". After an
agent has read a mail or a web page, somebody else may be speaking through it, so much smaller limits apply.

**A person asks a person.** A request that is only too big can be approved by a second one, with their own key, for exactly
that request and once.

**After an incident you know what left.** The gate writes every answer into an encrypted journal before it gives it: which
records, when, and with whose pass.

## What it does not do

- **It can't take anything back.** What a person was allowed to see has left. The gate limits how much that is.
- **It doesn't protect new data on its way in.** An attacker inside your app sees what people type in from then on.
- **It doesn't close your other exits.** Values in the open can leave your app any way your network allows. Let the app's
  computer reach only what it needs.
- **Its look at free text is weak.** Before the gate sends the app's own words outside, it looks for card numbers, bank
  accounts, keys and your forbidden words, but text can always be disguised:

<!-- disguises -->
  | A card number written | Stopped? |
  | --- | --- |
  | as it is | yes |
  | without spaces, in a sentence | yes |
  | with dots | yes |
  | base64 | yes |
  | base64 in base64 in base64 | yes |
  | hex | yes |
  | percent-encoded | yes |
  | invisible characters between the digits | yes |
  | digits of another script (٤٠٠٠…) | yes |
  | a letter between all digits | **no** |
  | backwards | **no** |
  | in words | **no** |
  | each digit plus one | **no** |
  | half now, half in the next message | **no** |
<!-- /disguises -->

- **Who owns the gate's computer owns the data.** Give it a computer, or at least a user and a container, of its own.
- **You can't search by an encrypted field.** Look people up by something you keep in the open, such as their number.
- **Somebody with a stolen pass can lock that person out.** When in doubt the gate stays closed.
- **It is one program on one computer.** Two would count separately. If it is down, encrypted values can't be read.
- **It is new.** It has been tested as described here, but nobody outside has reviewed it yet. We would like you to.

## How it is tested

Every test is an attacker: [tests/attacks.rs](tests/attacks.rs) against the rules, [tests/program.rs](tests/program.rs)
against the running program, with `kill -9` in the middle of work and a full disk. They cover racing requests, forged
passes, swapped and renamed values, replayed approvals and old rules. We also broke the gate on purpose in 19 places and
made sure that a test noticed each time.

<!-- numbers -->
- 16 kinds of forged pass: none taken.
- Two refusals with different reasons, told apart by how long they took: right 51% of the time in 1,200 tries, where guessing gives 50%, two more or less. Inside the gate, before it evens them out, it would be 75%.
- 3,000 real comments from three projects the text check had never seen: 2 stopped for no reason.
<!-- /numbers -->

The encryption isn't ours: XChaCha20-Poly1305 and sealed boxes from [RustCrypto](https://github.com/RustCrypto)
(audited by [NCC Group](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305) and
[Cure53](https://github.com/RustCrypto/nacl-compat/tree/master/crypto_box)), ML-KEM from RustCrypto (not audited yet),
signatures from AWS-LC.

**Quantum computers.** One that is big enough could open what is encrypted to a public key, also what somebody copied years
before. So:

| | Ready for it? |
| --- | --- |
| Your customers' data and the journal | Yes: 256-bit secret keys, no public key |
| The sealed rules | Yes: locked twice, with [ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final), the post-quantum standard, and with the audited sealed box around it. Who wants to read them has to break both |
| Your own copy of the rules, under its password | Yes, if the password is a long one |
| Signatures: yours, your people's, your company's sign-in | **Not yet.** They would have to be forged while they count, so nobody can collect them for later. We will change them when company sign-ins do |

Found a way around it? Please read [SECURITY.md](SECURITY.md).

## Licence

Apache 2.0. Made by [iotoWeb](https://iotoweb.com), who also make
[Agent Guard](https://agentguard.iotoweb.com) for the AI agents on your computer.
