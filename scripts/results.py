#!/usr/bin/env python3
"""Writes the measured numbers (results/*.json) into README.md. With --check it only says whether they are the same."""
import json
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
attack = json.loads((root / "results/attack.json").read_text())
work = json.loads((root / "results/real_work.json").read_text())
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
c, s, t = work["comments"], attack["speed_ms"], attack["timing"]
parts["numbers"] = "\n".join([
    f"- {attack['forged']['tried']} kinds of forged pass: {attack['forged']['taken'] or 'none'} taken.",
    f"- Two refusals with different reasons, told apart by how long they took: right {t['at_the_door']:.0f}% of the time, where "
    f"guessing gives 50%. Inside the gate, before it evens them out, it would be {t['inside']:.0f}%.",
    f"- {n(c['read'])} real comments from three projects the text check had never seen: {sum(c['found'].values())} stopped for no reason.",
    f"- An answer takes {s['one']} ms for one record and {s['ten']} ms for ten, most of it waiting for the disk to have the journal "
    f"(99 of 100 under {s['ten_p99']} ms). With 64 asking at once it gives {n(round(s['a_second'], -2))} answers a second. Measured on a Mac.",
])
new = readme
for name, text in parts.items():
    new = re.sub(f"(<!-- {name} -->\n).*?(<!-- /{name} -->)", lambda m: f"{m[1]}{text}\n{m[2]}", new, flags=re.S)
if "--check" in sys.argv:
    sys.exit("README.md has other numbers than results/. Run scripts/results.py" if new != readme else 0)
(root / "README.md").write_text(new)
