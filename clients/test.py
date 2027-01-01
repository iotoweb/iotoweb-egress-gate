#!/usr/bin/env python3
"""cargo build && clients/test.py: both clients and a browser's key against the real program."""
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from egress_gate import Gate, NotReleased  # noqa: E402

EXE = str(HERE.parent / "target" / "debug" / "egress-gate")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Clients(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.at, self.orders = f"http://127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"

    def tearDown(self):
        self.gate.kill()
        self.gate.wait()
        self.tmp.cleanup()

    def cli(self, *args):
        return subprocess.run([EXE, *args], cwd=self.dir, check=True, capture_output=True, text=True).stdout.strip()

    def start(self, mia, app):
        owner = self.cli("key", "owner.key")
        public = self.cli("init", "gate", "--owner", owner)
        example = (HERE.parent / "rules.example.toml").read_text().replace('hours_utc = "07:00-19:00"\n', "")
        example = example.replace('"ed25519:11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"', f'"""{mia}"""')
        (self.dir / "rules.toml").write_text(example)
        self.cli("seal", "rules.toml", "--key", "owner.key", "--gate", public, "--out", "gate/rules.sealed")
        run = [EXE, "run", "gate", "--app", app, "--orders", self.orders]
        self.gate = subprocess.Popen(run, cwd=self.dir, stderr=subprocess.PIPE, text=True)
        self.assertIn("the rules decide", self.gate.stderr.readline())
        self.gate.stderr.close()
        return public

    def test_python_over_a_unix_socket(self):
        mia = self.cli("key", "mia.key")
        at = f"unix:{self.dir}/app.sock"
        public = self.start(mia, at)
        gate = Gate(at)
        row = gate.seal("customers", 42, {"name": "Ada", "card": "4111 1111 1111 1111"})
        self.assertNotIn("Ada", json.dumps(row))
        pass_ = self.cli("pass", "--key", "mia.key", "--as", "mia@example.com", "--gate", public)
        self.assertEqual(gate.open(pass_, "customers", 42, {"name": row["name"]}), {"name": "Ada"})
        with self.assertRaises(NotReleased) as no:
            gate.open(pass_, "customers", 42, {"card": row["card"]})
        self.assertEqual(len(no.exception.reference), 10)
        with self.assertRaises(ValueError):
            gate.seal("customers", 42, {"nickname": "A"})

    def test_javascript_with_a_browsers_key(self):
        # One program makes the key, waits until the gate knows its public half, and then uses it.
        script = f"""
            import {{ Gate, NotReleased }} from "{HERE}/egress-gate.mjs";
            import {{ PersonKey }} from "{HERE}/person-key.mjs";
            import {{ createInterface }} from "node:readline/promises";
            const key = await PersonKey.make();
            console.log(JSON.stringify(await key.publicKey()));
            const [name] = [(await createInterface({{ input: process.stdin }})[Symbol.asyncIterator]().next()).value];
            const gate = new Gate("{self.at}");
            const row = await gate.seal("customers", 7, {{ name: "Grace", card: "x" }});
            const pass = await key.pass({{ person: "mia@example.com", gate: name, atMost: 1 }});
            const open = (field) => gate.open(pass, "customers", 7, {{ [field]: row[field] }})
              .catch((e) => e instanceof NotReleased ? "no" : String(e));
            const readable = await crypto.subtle.exportKey("pkcs8", key.pair.privateKey).then(() => true, () => false);
            console.log(JSON.stringify([await open("name"), await open("card"), readable]));
            process.exit(0);
        """
        run = ["node", "--input-type=module", "-e", script]
        js = subprocess.Popen(run, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.start(json.loads(js.stdout.readline()), self.at.removeprefix("http://"))
        name = json.load(urllib.request.urlopen(self.at + "/health"))["gate"]
        out, _ = js.communicate(name + "\n", timeout=30)
        self.assertEqual(json.loads(out), [{"name": "Grace"}, "no", False])


if __name__ == "__main__":
    unittest.main()
