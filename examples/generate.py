"""Generate only original, inert synthetic ZIPs and a matching manifest."""
import argparse
import hashlib
import json
import zipfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("output_dir", type=Path)
parser.add_argument("--conflict", action="store_true")
args = parser.parse_args()
args.output_dir.mkdir(parents=True, exist_ok=True)
mods = []
for name, member, requires in [
    ("base", "data/base.txt", {}),
    ("addon", "data/base.txt" if args.conflict else "data/addon.txt", {"base": ">=1.0.0,<2.0.0"}),
]:
    filename = name + ".zip"
    path = args.output_dir / filename
    # Don't overwrite existing files: this is a disposable demo generator.
    with zipfile.ZipFile(path, "x", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, "Original plain-text test fixture: " + name)
    mods.append({
        "id": name, "version": "1.0.0", "archive": filename, "game_version": ">=1.0.0,<2.0.0",
        "dependencies": requires, "license": "MIT", "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    })
with (args.output_dir / "pack.json").open("x") as f:
    json.dump({"schema_version": 1, "target": {"game": "demo-game", "version": "1.2.0"}, "mods": mods}, f, indent=2)
    f.write("\n")
