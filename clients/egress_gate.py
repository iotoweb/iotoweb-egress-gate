"""Talk to an egress gate from Python. One file, nothing to install.

    gate = Gate("http://127.0.0.1:7811")            # or "unix:/run/egress-gate/app.sock"
    row = gate.seal("customers", "42", {"name": "Ada", "card": "4111 …"})   # store what comes back
    gate.open(pass_, "customers", "42", {"name": row["name"]})["name"]      # "Ada", if the rules agree
"""
import http.client
import json
import socket
import urllib.parse


class NotReleased(Exception):
    """The gate said no. It never says why; people who may approve find the reason under the reference."""

    def __init__(self, reference):
        super().__init__(f"Not released. Reference {reference}")
        self.reference = reference


class _Unix(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("gate", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Gate:
    def __init__(self, at="http://127.0.0.1:7811", timeout=30):
        self._at, self._timeout = at, timeout

    def _post(self, path, ask):
        if self._at.startswith("unix:"):
            line = _Unix(self._at[5:], self._timeout)
        else:
            line = http.client.HTTPConnection(urllib.parse.urlsplit(self._at).netloc, timeout=self._timeout)
        try:
            line.request("POST", path, json.dumps(ask).encode(), {"content-type": "application/json"})
            answer = line.getresponse()
            said = json.loads(answer.read())
        finally:
            line.close()
        if answer.status == 403:
            raise NotReleased(said["reference"])
        if answer.status != 200:
            raise ValueError(said.get("error", said))
        return said

    def seal_many(self, items):
        """items: [{"table", "record", "fields": {name: value}}]. The same list comes back, encrypted."""
        return self._post("/v1/seal", {"items": items})["items"]

    def seal(self, table, record, fields):
        return self.seal_many([{"table": table, "record": str(record), "fields": fields}])[0]["fields"]

    def open_many(self, pass_, items, after_outside_text=False):
        """All of it, or NotReleased: a list is never quietly shorter."""
        ask = {"pass": pass_, "items": items, "after_outside_text": after_outside_text}
        return self._post("/v1/open", ask)["items"]

    def open(self, pass_, table, record, fields, after_outside_text=False):
        items = [{"table": table, "record": str(record), "fields": fields}]
        return self.open_many(pass_, items, after_outside_text)[0]["fields"]

    def send(self, pass_, to, items, body, after_outside_text=False):
        """The gate puts the values where body says "{{table/record/field}}" and sends it. Gives the place's status."""
        ask = {"pass": pass_, "to": to, "items": items, "body": body, "after_outside_text": after_outside_text}
        return self._post("/v1/send", ask)["status"]
