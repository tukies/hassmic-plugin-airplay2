#!/usr/bin/env python3
"""The third-party notices at the end of LICENSE: what the crates linked into the plugin ask a binary to carry.

    tools/notices.py            rewrite LICENSE from the marker line down
    tools/notices.py --check    fail when what is there is not what would be written (CI, after the build: the
                                crates' sources are then in cargo's registry)

The crates are those `cargo metadata` resolves for the `plugin` program on the Echo's target (armv7 musl): the
normal dependencies of the workspace's root package, followed down, without proc-macro crates (they run in the
compiler and are not in the program) and without build dependencies.  What the Rust toolchain links in statically
(musl libc, the standard library) is listed with them, under MIT.  Each is listed under the licence taken:
MIT wherever the crate offers it (with the copyright lines of its licence file, the MIT text once), BSD-3-Clause
with its licence file in full (clause 2: reproduced in the documentation of a binary), MPL-2.0 with where its
source is (section 3.2(a)).  A crate under anything else stops this script: its notice has to be decided by hand.

The package carries LICENSE as its only notice file (sdk/plugcheck.py: at most 64 KiB); this checks it fits.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LICENSE = os.path.join(ROOT, "LICENSE")
TARGET = "armv7-unknown-linux-musleabihf"
PROGRAM = "plugin"
LIMIT = 65536
MARKER = "Third-party notices (tools/notices.py writes everything from this line down)"

MIT_TEXT = """\
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of
the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

MIT_FILES = ("LICENSE-MIT", "LICENSE-MIT.md", "LICENSE-MIT.txt", "LICENSE", "LICENSE.md", "LICENSE.txt", "COPYRIGHT")
BSD_FILES = ("LICENSE-BSD", "LICENSE-BSD-3-Clause", "LICENSE", "LICENSE.md", "LICENSE.txt")


def die(msg):
    sys.exit(f"notices.py: {msg}")


def metadata():
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET],
        cwd=os.path.join(ROOT, "rust"), check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def linked(meta):
    """The registry packages linked into PROGRAM's package, sorted by name and version."""
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [p["id"] for p in meta["packages"] if p["name"] == PROGRAM and p["source"] is None]
    if len(roots) != 1:
        die(f"no single workspace package named {PROGRAM}")
    seen, todo = set(), list(roots)
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if not any(k["kind"] is None for k in d["dep_kinds"]):
                continue
            p = pkgs[d["pkg"]]
            if any("proc-macro" in t["kind"] for t in p["targets"]):
                continue
            todo.append(d["pkg"])
    out = [pkgs[i] for i in seen if pkgs[i]["source"] is not None]
    return sorted(out, key=lambda p: (p["name"], [int(x) if x.isdigit() else x for x in re.split(r"[.+-]", p["version"])]))


def options(expr):
    """The licences a crate offers, one of which is taken (an AND, or anything else this cannot read: None)."""
    e = expr.strip()
    if e.startswith("(") and e.endswith(")"):
        e = e[1:-1]
    parts = [x.strip() for x in re.split(r"\s+OR\s+|/", e)]
    if any(not re.fullmatch(r"[A-Za-z0-9.+-]+", x) for x in parts):
        return None
    return parts


def read_first(p, names):
    d = os.path.dirname(p["manifest_path"])
    for n in names:
        f = os.path.join(d, n)
        if os.path.isfile(f):
            with open(f, encoding="utf-8", errors="replace") as fh:
                return fh.read()
    return None


def copyright_lines(p):
    text = read_first(p, MIT_FILES) or ""
    lines = []
    for l in text.splitlines():
        l = " ".join(l.split())
        if re.match(r"(?i)copyright\b", l) and "[yyyy]" not in l and "notice" not in l.lower() and l not in lines:
            lines.append(l)
    if lines:
        return lines
    who = ", ".join(a.split(" <")[0] for a in p.get("authors") or [])
    return [f"(no copyright line in its licence file; its authors: {who or 'the ' + p['name'] + ' developers'})"]


def clean(text):
    return "\n".join(l.rstrip() for l in text.strip("\n").splitlines()) + "\n"


def notices(meta):
    mit, bsd, mpl = [], [], []
    for p in linked(meta):
        opts = options(p.get("license") or "")
        name = f"{p['name']} {p['version']}"
        if opts is None:
            die(f"{name}: licence {p.get('license')!r} needs a notice decided by hand")
        if "MIT" in opts:
            mit.append((name, copyright_lines(p)))
        elif "BSD-3-Clause" in opts:
            text = read_first(p, BSD_FILES)
            if text is None:
                die(f"{name}: BSD-3-Clause without a licence file")
            bsd.append((name, clean(text)))
        elif "MPL-2.0" in opts:
            mpl.append((name, p.get("repository") or ""))
        else:
            die(f"{name}: licence {p.get('license')!r} needs a notice decided by hand")
    o = [MARKER, "", f"The program in this package is built with these Rust crates (rust/Cargo.lock, for {TARGET}). Where a",
         "crate offers a choice of licences, the one it is listed under here is the one taken.", ""]
    if mit:
        o += ["MIT licence. Each of these crates carries the permission notice below with its copyright lines:", ""]
        for name, lines in mit:
            o.append(f"  {name}")
            o += [f"    {l}" for l in lines]
        o += ["", f"  Also linked in statically from the Rust toolchain (rust-std for {TARGET}):",
              "  musl libc",
              "    Copyright (c) 2005-2020 Rich Felker, et al.",
              "  the Rust standard library (core, alloc, std) and the crates it bundles (each offers MIT)",
              "    Copyright (c) The Rust Project Contributors"]
        o += ["", *MIT_TEXT.splitlines(), ""]
        o += ["LLVM's compiler-rt builtins and libunwind, which the Rust toolchain bundles, are under Apache-2.0 WITH",
              "LLVM-exception, which asks no notice of a program built with them.", ""]
    if bsd:
        o += ["BSD-3-Clause. Each of these crates' licence, as it carries it:", ""]
        groups = {}
        for name, text in bsd:
            groups.setdefault(text, []).append(name)
        for text, names in groups.items():
            o += [f"  {', '.join(names)}:", "", *text.splitlines(), ""]
    if mpl:
        o += ["Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). These crates are used unmodified; their",
              "source code is available from crates.io (https://crates.io/crates/<name>/<version>) and from the",
              "repository each names:", ""]
        for name, repo in mpl:
            o.append(f"  {name}" + (f": {repo}" if repo else ""))
        o.append("")
    return "\n".join(o).rstrip("\n") + "\n"


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] not in ([], ["--check"]):
        die("usage: tools/notices.py [--check]")
    with open(LICENSE, encoding="utf-8") as f:
        old = f.read()
    head = old.split(MARKER, 1)[0].rstrip("\n") + "\n\n"
    new = head + notices(metadata())
    if any(chr(c) in new for c in (0x2014, 0x2015)):
        die("a long dash in the notices: replace it in the source of the text")
    size = len(new.encode("utf-8"))
    if size > LIMIT:
        die(f"LICENSE would be {size} bytes, over the package's {LIMIT}")
    if check:
        if new != old:
            die("LICENSE's third-party notices are not current: run tools/notices.py")
        print(f"notices.py: LICENSE is current ({size} bytes of {LIMIT})")
        return
    with open(LICENSE, "w", encoding="utf-8") as f:
        f.write(new)
    print(f"notices.py: LICENSE written ({size} bytes of {LIMIT})")


if __name__ == "__main__":
    main()
