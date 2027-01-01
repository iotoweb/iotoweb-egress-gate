#!/usr/bin/env python3
"""Real work to test the gate with: what the maintainers of a public project answered, for examples/real_work.rs.

    scripts/public_work.py OWNER/PROJECT 2026-09-25 OUT_FOLDER

Writes OUT_FOLDER/PROJECT.csv (when, who, which issue: people and issues are numbered, no name is kept) and
OUT_FOLDER/PROJECT.jsonl (the last thousand comments' texts, without who wrote them). Needs the `gh` command, signed in.
Please don't publish the files: they are about real people's working days.
"""
import datetime
import json
import pathlib
import subprocess
import sys

project, since, folder = sys.argv[1], sys.argv[2] + "T00:00:00Z", pathlib.Path(sys.argv[3])
rows, texts = [], []
for page in range(1, 500):
    ask = f"/repos/{project}/issues/comments?since={since}&sort=created&direction=asc&per_page=100&page={page}"
    got = subprocess.run(["gh", "api", ask], capture_output=True, text=True)
    if got.returncode:
        sys.exit(got.stderr)
    comments = json.loads(got.stdout)
    if not comments:
        break
    for c in comments:
        user = c["user"] or {"type": "gone"}
        if c["created_at"] < since or user["type"] != "User":
            continue
        texts.append(c["body"] or "")
        if c["author_association"] in ("MEMBER", "COLLABORATOR", "OWNER"):
            rows.append((c["created_at"], user["login"], c["issue_url"]))
rows.sort()
who, what = {}, {}
folder.mkdir(parents=True, exist_ok=True)
name = project.split("/")[1]
with open(folder / f"{name}.csv", "w") as f:
    for at, person, issue in rows:
        seconds = int(datetime.datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp())
        f.write(f"{seconds},{who.setdefault(person, len(who) + 1)},{what.setdefault(issue, len(what) + 1)}\n")
with open(folder / f"{name}.jsonl", "w") as f:
    f.writelines(json.dumps(t) + "\n" for t in texts[-1000:])
print(f"{project}: {len(rows)} answers by {len(who)} people to {len(what)} issues")
