#!/usr/bin/env python3
"""Diff two jsminer reports. Prompt tuning without this is guesswork: every
calibration change both suppresses noise and buries real findings, and only a
diff shows you the second half."""
import json
import re
import sys
from collections import Counter

SEV = ["high", "medium", "low", "info"]
C = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m", "info": "\033[90m",
     "add": "\033[92m", "del": "\033[91m", "r": "\033[0m", "b": "\033[1m", "d": "\033[90m"}


def canon(v):
    """Match artifacts across runs despite cosmetic drift. The model re-spells the
    same thing between runs ("/makercheckers/{id}?command=" vs "/makercheckers/{id}",
    bare host vs https:// host); keying the diff on the raw string reports those as
    a loss plus a gain and inflates apparent churn."""
    v = v.strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = re.sub(r"\{[^}]*\}", "{}", v)
    v = re.sub(r"[?&][a-z_]+=$", "", v)
    return v.strip("/ ?&=")


def load(p):
    d = json.load(open(p))
    out = {}
    for f in d["findings"]:
        out.setdefault(canon(f["value"]), f)
    return d, out


def main():
    if len(sys.argv) != 3:
        print("usage: diffreport.py OLD.json NEW.json", file=sys.stderr)
        return 2
    (od, o), (nd, n) = load(sys.argv[1]), load(sys.argv[2])

    def counts(d):
        c = Counter(f["severity"] for f in d["findings"])
        return "  ".join(f"{C[s]}{s} {c.get(s,0)}{C['r']}" for s in SEV)

    print(f"\n{C['b']}OLD{C['r']} {sys.argv[1]}  {len(od['findings'])} findings   {counts(od)}")
    print(f"{C['b']}NEW{C['r']} {sys.argv[2]}  {len(nd['findings'])} findings   {counts(nd)}")
    for d, lbl in ((od, "old"), (nd, "new")):
        sp = d.get("spend", {})
        print(f"{C['d']}  {lbl}: ${sp.get('usd',0):.4f}  {sp.get('calls',0)} calls  "
              f"{d.get('dropped_ungrounded',0)} ungrounded  {d.get('dropped_prose',0)} prose{C['r']}")

    gained = [n[k] for k in n.keys() - o.keys()]
    lost = [o[k] for k in o.keys() - n.keys()]
    both = o.keys() & n.keys()
    moved = [(o[k], n[k]) for k in both if o[k]["severity"] != n[k]["severity"]]
    cosmetic = [(o[k], n[k]) for k in both if o[k]["value"] != n[k]["value"]]

    def dump(title, items, mark, col):
        if not items:
            return
        print(f"\n{col}{C['b']}{title} ({len(items)}){C['r']}")
        for f in sorted(items, key=lambda x: (SEV.index(x["severity"]), x["value"])):
            print(f"  {col}{mark}{C['r']} {C[f['severity']]}{f['severity']:<6}{C['r']} "
                  f"{f['category']:<14} {f['value'][:66]}")

    dump("GAINED", gained, "+", C["add"])
    dump("LOST", lost, "-", C["del"])

    if moved:
        up = [m for m in moved if SEV.index(m[1]["severity"]) < SEV.index(m[0]["severity"])]
        dn = [m for m in moved if SEV.index(m[1]["severity"]) > SEV.index(m[0]["severity"])]
        print(f"\n{C['b']}RESEVERITY ({len(moved)}){C['r']}  "
              f"{C['add']}{len(up)} promoted{C['r']} / {C['del']}{len(dn)} demoted{C['r']}")
        for a, b in sorted(moved, key=lambda m: SEV.index(m[1]["severity"])):
            arrow = "UP  " if SEV.index(b["severity"]) < SEV.index(a["severity"]) else "DOWN"
            print(f"  {arrow} {C[a['severity']]}{a['severity']}{C['r']} -> "
                  f"{C[b['severity']]}{b['severity']}{C['r']}  {b['value'][:60]}")

    if cosmetic:
        print(f"\n{C['d']}{C['b']}COSMETIC ({len(cosmetic)}){C['r']}"
              f"{C['d']}  same artifact, re-spelled -- not a change{C['r']}")
        for a, b in cosmetic:
            print(f"  {C['d']}~ {a['value'][:40]:<42} -> {b['value'][:40]}{C['r']}")

    print(f"\n{C['d']}{'-'*70}{C['r']}")
    print(f"+{len(gained)} / -{len(lost)} / {len(moved)} reseverity / {len(cosmetic)} cosmetic")
    if lost:
        print(f"{C['del']}check LOST for real findings buried by a calibration change.{C['r']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
