#!/usr/bin/env python3
"""Writes the measured numbers (results/*.json) into README.md. With --check it only says whether they are the same."""
import json
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
attack = json.loads((root / "results/attack.json").read_text())
work = json.loads((root / "results/real_work.json").read_text())
overhead = json.loads((root / "results/overhead.json").read_text())
readme = (root / "README.md").read_text()


def n(x):
    return f"{int(x):,}"


def table(head, rows):
    return "\n".join(["| " + " | ".join(r) + " |" for r in [head, ["---"] + ["---:"] * (len(head) - 1), *rows]])


by = {(d["decoys"], d["who"]): d for d in attack["decoys"]}
few, many, all_ = by[20, "one person's key"], by[200, "one person's key"], by[200, "everybody's keys"]
cards = by[200, "card numbers, one key"]
parts = {
    "attack": table(["The attacker also has", "Customers read in 1 day", "in 30 days", "in 30 days, with 200 decoys"], [
        ["nothing", *[n(attack["database"][k]) for k in ("day", "month")], "0"],
        ["one person's key", n(attack["one"]["day"]), n(attack["one"]["month"]), f"**{n(many['usual'])}**"],
        ["the keys of everybody who may see customers", n(attack["all"]["day"]), n(attack["all"]["month"]), f"**{n(all_['usual'])}**"],
        ["card numbers, with the key of one who may see them", n(attack["one_cards"]["day"]), n(attack["one_cards"]["month"]), f"**{n(cards['usual'])}**"],
    ]) + f"\n\nDecoys are luck, so their numbers are the middle of {many['tries']} tries. In 1 of 20 the thief got more: over "
    f"{n(many['one_in_20'])} with one key, over {n(all_['one_in_20'])} with everybody's. With only 20 decoys, one person's key was worth {n(few['usual'])}.",
}
rows = [w for w in work["work"] if w["limits"] == "one and a half times it"]
names = {"vscode": "microsoft/vscode", "flutter": "flutter/flutter", "godot": "godotengine/godot"}
mass = sum(w["mass_reply_days"] for w in rows)
days, stops = sum(w["person_days"] for w in rows), sum(w["days_with_a_stop"] for w in rows)
parts["work"] = table(["Project", "People", "Working days", "Days with a stop"], [
    [names[w["project"]], n(w["people"]), n(w["person_days"]), n(w["days_with_a_stop"])] for w in rows
]) + (f"\n\nThat is {stops} of {n(days)} days ({100 * stops / days:.1f}%). On {mass} of them somebody sent mass replies, ten or more in a minute. "
      f"The other {stops - mass} were very long days, or the day after one: real work, and with the gate that person would have "
      "had to ask a colleague for a yes. Answering an issue isn't the same as opening a customer, but it is how real people's days go.")
parts["disguises"] = "\n".join(
    "  " + line for line in table(["A card number written", "Stopped?"], [
        [d["how"], "yes" if d["stopped"] else "**no**"] for d in attack["disguises"]]).replace("---:", "---").split("\n"))
c, t = work["comments"], attack["timing"]
parts["numbers"] = "\n".join([
    f"- {attack['forged']['tried']} kinds of forged pass: {attack['forged']['taken'] or 'none'} taken.",
    f"- Two refusals with different reasons, told apart by how long they took: right {t['at_the_door']:.0f}% of the time in {n(t['tries'])} tries, "
    f"where guessing gives 50%, two more or less. Inside the gate, before it evens them out, it would be {t['inside']:.0f}%.",
    f"- {n(c['read'])} real comments from three projects the text check had never seen: {sum(c['found'].values())} stopped for no reason.",
])
on = [overhead["linux"], overhead["mac"]]


def ms(x):
    return f"{x:.1f} ms"


linux, mac = on
most = max(o["open_25"]["ms"] for o in on)
text, long_ = mac["stored_bytes"]["name"], mac["stored_bytes"]["long text"]
parts["cost"] = "People don't notice it: a page that takes 200 ms takes " + (
    f"{200 + on[0]['open_25']['ms']:.0f} to {200 + most:.0f} ms. That holds when the app asks once for everything on the page.\n\n") + table(
    ["", "Linux server", "Mac"], [
        ["Show one record", *[ms(o["open_1"]["ms"]) for o in on]],
        ["Show a list of 25", *[ms(o["open_25"]["ms"]) for o in on]],
        ["Show a list of 100", *[ms(o["open_100"]["ms"]) for o in on]],
        ["Store one record", *[ms(o["store_one"]["ms"]) for o in on]],
        ["Processor time for a list of 25", *[ms(o["open_25"]["processor_ms"]) for o in on]],
        ["Records encrypted in a second, when you begin", *[n(o["seal_first"]["records_a_second"]) for o in on]],
        ["Memory at the start", *[f"{o['memory_start_mb']:.0f} MB" for o in on]],
        ["Memory after 20,000 records in a day", *[f"{o['memory_after_all_mb']:.0f} MB" for o in on]],
    ]) + f"""

- **A slow disk makes it slower.** Before anything leaves, the gate waits until its journal is safely on the disk. That is most
  of the Mac's time. On a disk that takes 5 ms to confirm a write, plan 5 ms more for a page. The way between your app's computer and the gate's comes on top.
- **Many at once:** with 64 asking in the same moment, the Mac gives {n(round(attack["speed_ms"]["a_second"], -2))} answers a second.
- **Space:** a name of {text[0]} characters is stored as {text[1]}, a text of {n(long_[0])} as {n(long_[1])}. The journal grows by about
  60 MB for 100,000 answers with three records each.
- **A refusal takes about {mac["refusal_ms"]:.0f} ms, on purpose.** It waits 100 ms and a little more by chance, so its time doesn't say why.
- **Fields you don't encrypt cost nothing.** The app reads them from its database as before.

Measured with the real program over HTTP, a new connection for each request, a name and an e-mail address in each record. The Linux server is the free one
[GitHub runs our tests on]({linux["run"]}) ({linux["computer"].split(", ")[1]}), the slower of the two kinds we got. Measure yours in ten seconds: `cargo build --release && python3 scripts/overhead.py`."""
new = readme
for name, text in parts.items():
    new = re.sub(f"(<!-- {name} -->\n).*?(<!-- /{name} -->)", lambda m: f"{m[1]}{text}\n{m[2]}", new, flags=re.S)
if "--check" in sys.argv:
    sys.exit("README.md has other numbers than results/. Run scripts/results.py" if new != readme else 0)
(root / "README.md").write_text(new)
