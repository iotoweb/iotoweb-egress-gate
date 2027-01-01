#!/usr/bin/env python3
"""cargo build --release && python3 scripts/overhead.py

What the gate costs an app: time for each request, processor, memory and disk. It runs the real program and asks it over
HTTP with the Python client, as an app does. Half a minute. Prints a table, and with --save writes this computer's numbers
to results/overhead.json (scripts/results.py puts them into the README).
"""
import json
import os
import pathlib
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "clients"))
from egress_gate import Gate, NotReleased  # noqa: E402

EXE = str(ROOT / "target" / "release" / "egress-gate")
CUSTOMERS = 20_000
RULES = """
company = "Measured"
[data.customers]
name = "personal"
email = "personal"
card = "secret"
[care.personal]
person_per_day = 1000000
everyone_per_day = 1000000
[care.secret]
person_per_day = 1000000
everyone_per_day = 1000000
[role.support]
may_see = ["customers.name", "customers.email"]
at_once = 500
per_hour = 1000000
per_day = 1000000
[person."mia@example.com"]
role = "support"
key = "{mia}"
[everyone]
per_hour = 1000000
per_day = 1000000
[lock]
refusals = 1000
"""


def port():
    """Below the ports a system gives to outgoing connections, so that none of those can be on it."""
    for p in range(21_000 + os.getpid() % 5000, 32_000):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue


class Program:
    """The running gate, and what the system says it has used."""

    def __init__(self, folder):
        self.at = f"127.0.0.1:{port()}"
        args = [EXE, "run", "gate", "--app", self.at, "--orders", f"unix:{folder}/orders.sock"]
        self.p = subprocess.Popen(args, cwd=folder, stderr=subprocess.DEVNULL)
        for _ in range(500):
            try:
                urllib.request.urlopen(f"http://{self.at}/health").read()
                break
            except OSError:
                time.sleep(0.01)
        self.gate = Gate(f"http://{self.at}")

    def processor(self):
        """Seconds of processor time so far."""
        if sys.platform == "linux":
            part = pathlib.Path(f"/proc/{self.p.pid}/stat").read_text().rsplit(")", 1)[1].split()
            return (int(part[11]) + int(part[12])) / os.sysconf("SC_CLK_TCK")
        said = subprocess.run(["ps", "-o", "cputime=", "-p", str(self.p.pid)], capture_output=True, text=True).stdout.strip()
        total = 0.0
        for x in said.replace("-", ":").split(":"):
            total = total * 60 + float(x)
        return total

    def memory(self):
        """MB in use now."""
        said = subprocess.run(["ps", "-o", "rss=", "-p", str(self.p.pid)], capture_output=True, text=True).stdout
        return int(said) / 1024

    def stop(self):
        self.p.kill()
        self.p.wait()


def measure(ask, times, program):
    """Milliseconds for each request as the app sees it, and the gate's processor time for each."""
    took, before = [], program.processor()
    for i in range(times):
        t = time.perf_counter()
        ask(i)
        took.append((time.perf_counter() - t) * 1000)
    took.sort()
    used = (program.processor() - before) * 1000 / times
    return {"ms": round(statistics.median(took), 2), "ms_99": round(took[int(times * 0.99)], 2), "processor_ms": round(used, 2)}


with tempfile.TemporaryDirectory() as folder:
    here = pathlib.Path(folder)

    def cli(*args):
        return subprocess.run([EXE, *args], cwd=folder, check=True, capture_output=True, text=True).stdout.strip()

    owner, mia = cli("key", "owner.key"), cli("key", "mia.key")
    (here / "rules.toml").write_text(RULES.replace("{mia}", mia))
    public = cli("init", "gate", "--owner", owner)
    cli("seal", "rules.toml", "--key", "owner.key", "--gate", public, "--out", "gate/rules.sealed")
    pass_ = cli("pass", "--key", "mia.key", "--as", "mia@example.com", "--gate", public)
    program = Program(folder)
    try:
        gate, got = program.gate, {"computer": f"{platform.system()} {platform.machine()}, {os.cpu_count()} processors"}
        got["memory_start_mb"] = round(program.memory(), 1)

        plain = [{"table": "customers", "record": str(i),
                  "fields": {"name": f"Customer Number {i:05}", "email": f"customer{i:05}@example.com", "card": f"4000 0000 0000 {i % 10000:04}"}}
                 for i in range(CUSTOMERS)]
        begin, before, rows = time.perf_counter(), program.processor(), []
        for i in range(0, CUSTOMERS, 500):
            rows += gate.seal_many(plain[i:i + 500])
        got["seal_first"] = {"records_a_second": round(CUSTOMERS / (time.perf_counter() - begin), -2),
                             "processor_ms_for_1000": round((program.processor() - before) * 1e6 / CUSTOMERS, 1)}
        got["stored_bytes"] = {k: [len(plain[7]["fields"][k]), len(rows[7]["fields"][k])] for k in plain[7]["fields"]}
        got["stored_bytes"]["long text"] = [2000, len(gate.seal("customers", "1", {"name": "A long letter. " * 133 + "Bye.."})["name"])]

        def some(first, n, *fields):
            return [{**r, "fields": {k: r["fields"][k] for k in fields}} for r in rows[first:first + n]]

        got["store_one"] = measure(lambda i: gate.seal_many([plain[i]]), 1000, program)
        for n in (1, 25, 100):
            asks = [some(i * n % (CUSTOMERS - n), n, "name", "email") for i in range(500)]
            got[f"open_{n}"] = measure(lambda i, asks=asks: gate.open_many(pass_, asks[i]), 500, program)

        journal = (here / "gate" / "journal").stat().st_size
        for i in range(0, CUSTOMERS, 100):
            gate.open_many(pass_, some(i, 100, "name"))
        got["journal_bytes_a_record"] = round(((here / "gate" / "journal").stat().st_size - journal) / CUSTOMERS)
        got["memory_after_all_mb"] = round(program.memory(), 1)

        def no(i):
            try:
                gate.open_many(pass_, some(i, 1, "card"))
                raise SystemExit("the gate gave out a card number")
            except NotReleased:
                pass
        got["refusal_ms"] = measure(no, 10, program)["ms"]
        got["program_mb"] = round(os.path.getsize(EXE) / 1e6, 1)
    finally:
        program.stop()

print(json.dumps(got, indent=1))
if "--save" in sys.argv:
    path = ROOT / "results" / "overhead.json"
    all_ = json.loads(path.read_text()) if path.exists() else {}
    all_["mac" if sys.platform == "darwin" else sys.platform] = got
    path.write_text(json.dumps(all_, indent=2, sort_keys=True) + "\n")
