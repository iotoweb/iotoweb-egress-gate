#!/usr/bin/env python3
"""cargo build --release && python3 examples/shop.py

A small shop with a gate, and a thief who takes over everything but the gate. Five seconds, nothing to install.
"""
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "clients"))
from egress_gate import Gate, NotReleased  # noqa: E402

EXE = str(ROOT / "target" / "release" / "egress-gate")
RULES = """
company = "Corner Shop"

[data.customers]
name = "personal"
card = "secret"

[care.personal]
person_per_day = 50
everyone_per_day = 200
[care.secret]
person_per_day = 5
everyone_per_day = 20

[role.support]
may_see = ["customers.name"]
at_once = 10
per_hour = 30
per_day = 50

[person."mia@shop.example"]
role = "support"
key = "{mia}"

[everyone]
per_hour = 100
per_day = 200

[lock]
refusals = 5
decoys = ["customers/250"]
"""


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def say(title):
    print(f"\n\033[1m{title}\033[0m")


with tempfile.TemporaryDirectory() as folder:
    def cli(*args):
        return subprocess.run([EXE, *args], cwd=folder, check=True, capture_output=True, text=True).stdout.strip()

    say("1. The owner writes the rules, and seals them for this one gate")
    owner, mia = cli("key", "owner.key"), cli("key", "mia.key")
    (pathlib.Path(folder) / "rules.toml").write_text(RULES.replace("{mia}", mia))
    print(cli("check", "rules.toml"))
    gate_key = cli("init", "gate", "--owner", owner)
    cli("seal", "rules.toml", "--key", "owner.key", "--gate", gate_key, "--out", "gate/rules.sealed")

    app, orders = f"127.0.0.1:{port()}", f"127.0.0.1:{port()}"
    program = subprocess.Popen([EXE, "run", "gate", "--app", app, "--orders", orders], cwd=folder, stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            try:
                urllib.request.urlopen(f"http://{app}/health")
                break
            except OSError:
                time.sleep(0.02)
        gate = Gate(f"http://{app}")

        say("2. The app stores 300 customers. This is what lies in its database")
        db = sqlite3.connect(":memory:")
        db.execute("create table customers (id text, name text, card text)")
        people = [{"table": "customers", "record": str(i), "fields": {"name": f"Customer {i}", "card": f"4000 {i:04}"}}
                  for i in range(300)]
        db.executemany("insert into customers values (?, ?, ?)",
                       [(s["record"], s["fields"]["name"], s["fields"]["card"]) for s in gate.seal_many(people)])
        print("  ", [str(x)[:46] + "…" if len(str(x)) > 46 else x for x in db.execute("select * from customers where id = '42'").fetchone()])

        def rows(ids, column="name", called=None):
            got = [db.execute(f"select id, {column} from customers where id = ?", (str(i),)).fetchone() for i in ids]
            return [{"table": "customers", "record": r, "fields": {called or column: v}} for r, v in got]

        say("3. Mia from support looks up customer 42")
        mias = cli("pass", "--key", "mia.key", "--as", "mia@shop.example", "--gate", gate_key)
        print("  ", gate.open_many(mias, rows([42]))[0]["fields"])

        say("4. A thief takes over the app, its database and Mia's pass")
        tries = {
            "300 customers at once": rows(range(300)),
            "one card number": rows([7], "card"),
            "the same card number, called a name": rows([7], "card", called="name"),
            "customers 245 to 254, a few at a time": rows(range(245, 255)),
            "customer 42, as Mia did a minute ago": rows([42]),
        }
        for what, items in tries.items():
            try:
                print(f"   {what}: got {len(gate.open_many(mias, items))}")
            except NotReleased as no:
                print(f"   {what}: {no}")

        say("5. What the owner finds on the gate's computer. The thief only ever saw the references")
        print("\n".join("   " + line for line in cli("log", "gate").splitlines()))
    finally:
        program.kill()
        program.wait()
