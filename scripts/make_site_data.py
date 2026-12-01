"""Run apk-gate on the fixture APKs and save the real output for the site."""
import io, json, pathlib, contextlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from apkgate import cli

runs = {}
for name in ("good", "bad"):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli.main(["check", f"fixtures/out/{name}.apk", "--policy", "gate.toml"])
    runs[name] = {"cmd": f"apk-gate check {name}.apk --policy gate.toml", "out": buf.getvalue().replace("fixtures/out/", ""), "exit": code}
(ROOT / "site/runs.json").write_text(json.dumps(runs, indent=1))
print({k: v["exit"] for k, v in runs.items()})
