"""Prints the licenses of everything inside hushkey.exe: python .github/third-party.py"""

import json
import subprocess
import sys
from pathlib import Path

PARTS = ("license", "licence", "copying", "notice", "copyright")
# Published without their license, which stands in another crate of the same repository.
SAME = {"alloc-stdlib": "alloc-no-stdlib", "asn1-rs-impl": "asn1-rs"}


def cargo(words):
    command = ["cargo", *words.split(), "--locked"]
    return subprocess.run(command, check=True, capture_output=True).stdout.decode()


def crates():
    """Every crate that is built into the program, without those that only build or test it."""
    tree = cargo("tree --target x86_64-pc-windows-msvc --edges normal --prefix none --format {p}")
    inside = {tuple(line.split()[:2]) for line in tree.splitlines()}
    found = json.loads(cargo("metadata --format-version 1"))["packages"]
    # Only the program itself has no source.
    return [p for p in found if p["source"] and (p["name"], f"v{p['version']}") in inside]


def main():
    texts = {}
    found = crates()
    folders = {crate["name"]: Path(crate["manifest_path"]).parent for crate in found}
    for crate in sorted(found, key=lambda c: c["name"]):
        name = f"{crate['name']} {crate['version']} ({crate['license']})"
        same = SAME.get(crate["name"])
        folder = folders[same] if same else Path(crate["manifest_path"]).parent
        files = [f for f in sorted(folder.iterdir()) if f.is_file() and f.name.lower().startswith(PARTS)]
        if "MIT" in crate["license"] and " AND " not in crate["license"]:
            # Where there is a choice, MIT is the one that this program takes.
            files = [f for f in files if "mit" in f.name.lower()] or files
        text = "\n\n".join(f.read_text("utf-8", "replace").strip() for f in files)
        if not text:
            sys.exit(f"no license found for {name}")
        texts.setdefault(text, []).append(name)
    for font in sorted(Path("assets/fonts").glob("*.ttf")):
        text = font.with_name(f"OFL-{font.stem}.txt").read_text("utf-8").strip()
        texts.setdefault(text, []).append(f"{font.stem} font (OFL-1.1)")

    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print("hushkey.exe contains the work of others. Thank you. These are their licenses.")
    for text, names in texts.items():
        print("\n" + "=" * 80, *names, "-" * 80, text, sep="\n")


main()
