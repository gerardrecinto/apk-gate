import argparse, json, sys, tomllib
from . import checks, inspect as insp

KB = 1024


def load_policy(path):
    if not path:
        return {}
    with open(path, "rb") as f:
        return tomllib.load(f)


def cmd_check(a):
    facts = insp.inspect(a.apk)
    findings, extra = checks.run(facts, load_policy(a.policy))
    if a.json:
        print(json.dumps({"facts": facts, "findings": [{"level": l, "id": i, "message": m} for l, i, m in findings]}, indent=2))
    else:
        m = facts["manifest"] or {}
        print(f'{a.apk}  {facts["size"] / KB:.0f} KB  {m.get("package")}  target {m.get("target_sdk")}  signed {"+".join(facts["signing"]) or "no"}')
        for lib in facts["native"]:
            al = min(lib["aligns"]) if lib["aligns"] else "n/a"
            print(f'  native {lib["name"]}  align {hex(al) if isinstance(al, int) else al}  offset {lib["offset"]}')
        print(f'  dex methods {extra["dex_methods"]}')
        for level, ident, msg in findings:
            print(f'  {level.upper():4}  {ident}: {msg}')
        print("PASS" if not findings else f"FAIL ({len(findings)})")
    return 1 if findings else 0


def cmd_diff(a):
    old, new = insp.inspect(a.old), insp.inspect(a.new)
    print(f'size {old["size"]} -> {new["size"]} ({new["size"] - old["size"]:+d} bytes)')
    for k in new["categories"]:
        d = new["categories"][k] - old["categories"][k]
        if d:
            print(f'  {k:10} {d:+d}')
    om, nm = sum(d["methods"] for d in old["dex"]), sum(d["methods"] for d in new["dex"])
    print(f'methods {om} -> {nm} ({nm - om:+d})')
    op, np_ = set((old["manifest"] or {}).get("permissions", [])), set((new["manifest"] or {}).get("permissions", []))
    for p in sorted(np_ - op):
        print(f'  + permission {p}')
    for p in sorted(op - np_):
        print(f'  - permission {p}')
    growth = (new["size"] - old["size"]) * 100 / max(old["size"], 1)
    limit = load_policy(a.policy).get("max_growth_pct")
    if limit is not None and growth > limit:
        print(f'FAIL size grew {growth:.1f}%, budget {limit}%')
        return 1
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="apk-gate", description="Fail a build when an APK breaks release rules.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check one APK against a policy")
    c.add_argument("apk")
    c.add_argument("--policy", help="gate.toml")
    c.add_argument("--json", action="store_true")
    c.set_defaults(fn=cmd_check)
    d = sub.add_parser("diff", help="compare two APKs")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--policy", help="gate.toml, reads max_growth_pct")
    d.set_defaults(fn=cmd_diff)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
