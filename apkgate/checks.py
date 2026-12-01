"""Policy checks. Each returns a list of (level, id, message); level is 'fail' or 'warn'."""
PAGE = 16384
METHOD_LIMIT = 65536

DEFAULT_POLICY = {
    "min_target_sdk": 35,
    "max_size_mb": 50,
    "deny_permissions": ["android.permission.READ_SMS", "android.permission.SEND_SMS",
                         "android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG",
                         "android.permission.RECORD_AUDIO"],
    "allow_cleartext": False,
    "require_signature": ["v2"],
}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def run(facts, policy):
    p = {**DEFAULT_POLICY, **policy}
    out = []
    m = facts["manifest"]

    bad = []
    for lib in facts["native"]:
        if lib["abi"] not in ("arm64-v8a", "x86_64", "riscv64"):
            continue
        if lib["aligns"] is None:
            continue
        if min(lib["aligns"] or [PAGE]) < PAGE:
            bad.append(f'{lib["name"]}: ELF segment alignment {hex(min(lib["aligns"]))}, needs {hex(PAGE)}')
        elif lib["stored"] and lib["offset"] % PAGE:
            bad.append(f'{lib["name"]}: stored at offset {lib["offset"]}, not a multiple of {PAGE}')
    if bad:
        out += [("fail", "native-16kb", b) for b in bad]

    if m is None:
        out.append(("fail", "manifest", "AndroidManifest.xml missing or unreadable"))
    else:
        if m["debuggable"]:
            out.append(("fail", "debuggable", "android:debuggable is true"))
        if m["cleartext"] and not p["allow_cleartext"]:
            out.append(("fail", "cleartext", "usesCleartextTraffic is true"))
        t = _int(m["target_sdk"])
        if t is None or t < p["min_target_sdk"]:
            out.append(("fail", "target-sdk", f'targetSdkVersion {m["target_sdk"]}, policy needs {p["min_target_sdk"]}'))
        denied = sorted(set(m["permissions"]) & set(p["deny_permissions"]))
        if denied:
            out.append(("fail", "permissions", "denied permissions: " + ", ".join(d.rsplit(".", 1)[-1] for d in denied)))

    total = sum(d["methods"] for d in facts["dex"])
    for d in facts["dex"]:
        if d["methods"] > METHOD_LIMIT:
            out.append(("fail", "dex-limit", f'{d["name"]} has {d["methods"]} methods, limit {METHOD_LIMIT}'))

    limit = int(p["max_size_mb"] * 1024 * 1024)
    if facts["size"] > limit:
        out.append(("fail", "size", f'{facts["size"]} bytes, budget {limit}'))

    missing = [s for s in p["require_signature"] if s not in facts["signing"]]
    if missing:
        out.append(("fail", "signing", f'missing signature scheme {", ".join(missing)} (found: {", ".join(facts["signing"]) or "none"})'))
    return out, {"dex_methods": total}
