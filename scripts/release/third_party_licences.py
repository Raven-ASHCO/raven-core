#!/usr/bin/env python3
"""The licences of the third party software in a Raven release.

Raven's programs are linked from several hundred crates of other authors,
some with C code inside. Most of their licences ask that a copy of the
licence travels with every binary. This writes that copy for one release,
from what cargo compiles for it, and stops when a text is missing.

Usage:
  third_party_licences.py write --out FILE [--json FILE] [--label TEXT]
      [--target TRIPLE] [--manifest-dir DIR] --select "SELECTION" ...
  third_party_licences.py check  [--target TRIPLE] ... | --all
  third_party_licences.py verify [--target TRIPLE] ... | --all
  third_party_licences.py scan --list FILE.json [--at-least N] PROGRAM ...
  third_party_licences.py --self-test

write
  --select is the package and feature choice of the release's own
  `cargo build` line (-p, --features, --no-default-features, --workspace,
  --exclude), in quotes; nothing else is taken. --manifest-dir is the folder
  cargo runs in for the selections that follow it (default: node/ of this
  checkout). A release made by two cargo commands names both. --target is
  the Rust target of the release (default: this computer's).

  The file has two lists and the texts:
    in the programs      the crates cargo compiles for the target
                         (cargo tree -e no-build,no-dev,no-proc-macro), the
                         Rust standard library, and the C libraries that
                         are compiled in with them (SQLite; SQLCipher and
                         OpenSSL only when the features that build them
                         are on);
    used to build them   macro crates and what they are made of (the rest
                         of cargo tree -e normal): they write code while
                         Raven is compiled.
  Raven's own crates are not listed (LICENSE and NOTICE cover them). A
  crate Raven carries with a change (node/third_party, forks.json) is
  listed, and says so. (A raven-core from before forks.json: every crate of
  third_party that is not under Raven's own licence.)

  A crate's texts are the licence files in its top folder, and files deeper
  inside only as INSIDE below says. A crate that ships no licence file gets
  the standard text its licence names: MIT with the copyright lines of its
  source files (or its authors), Apache-2.0 from licences/Apache-2.0.txt.

  --json writes the same list as data ({"crates": [...], "texts": {...}},
  the shape of the iPhone app's Licences.json), which `scan` reads.

check
  Everything `write` does but the files. --all goes through every release
  named in RELEASES below.

  Both stop with exit 1, naming each case, when
    - a crate has no licence text (no file, and no standard text fits its
      licence);
    - a crate's source is not in the cargo registry (cargo fetch --locked);
    - a crate has a licence file below its top folder that INSIDE does not
      name, or INSIDE names one that is not there;
    - a crate links or builds code that is not Rust (`links` in its
      manifest, or cc, cmake and the like to build it) and NATIVE does not
      say what that code is;
    - a folder of node/third_party is in the build and forks.json does not
      name it;
    - SQLCipher or OpenSSL is compiled in and its licence file is missing.

verify
  Is the list what cargo compiles? Asks cargo for the unit graph of the
  same build (cargo build --unit-graph: nothing is built) and compares: the
  first list must be exactly the crates compiled for the target, and every
  crate of the second one that cargo builds for the build machine. The unit
  graph is an unstable cargo option, so this one call sets
  RUSTC_BOOTSTRAP=1.

scan
  Is the list what the programs hold? A Rust program names the source files
  of the crates in it (panic messages). Every crate a given program names
  must be in the list (FILE.json from write --json). --at-least N fails
  when fewer than N crates are found: a check that finds nothing proves
  nothing.

The second list depends a little on the computer cargo runs on (macro
crates are built for it), so make the file where the release is built, as
the release scripts do. The first list does not.

Python 3.9 or newer, standard library only. Run it with `python3 -I`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import os
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
APACHE_FILE = HERE / "licences" / "Apache-2.0.txt"
# The text as apache.org publishes it (LICENSE-2.0.txt).
APACHE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

# Every release that is built from this workspace: what `check --all` and
# `verify --all` go through, so CI sees a missing text before a release
# does. Each release script passes its own selection, the same words as its
# cargo build line.
SHIPPED = "-p raven-node -p ash -p raven-swarm"
WITH_TOR = "-p ash -p raven-node --features raven-node/tor"
RELEASES: Tuple[Tuple[str, str, str], ...] = (
    ("terminal programs, macOS (build_unsigned.sh, build_reproducible.sh)", "aarch64-apple-darwin", SHIPPED),
    ("terminal programs, Linux x86_64", "x86_64-unknown-linux-gnu", SHIPPED),
    ("terminal programs, Linux aarch64", "aarch64-unknown-linux-gnu", SHIPPED),
    ("terminal programs, Windows", "x86_64-pc-windows-msvc", SHIPPED),
    ("Linux package x86_64 (make-linux.sh)", "x86_64-unknown-linux-gnu", WITH_TOR),
    ("Linux package aarch64 (make-linux.sh)", "aarch64-unknown-linux-gnu", WITH_TOR),
    (
        "macOS app engine (raven-macos, scripts/build-engine.sh)",
        "aarch64-apple-darwin",
        "-p raven-client -p raven-node --features raven-node/tor,raven-node/nearby-radio",
    ),
    (
        "Windows app engine (raven-windows, tools/make-release.ps1)",
        "x86_64-pc-windows-msvc",
        "-p raven-client -p raven-node --features raven-node/tor",
    ),
    ("Linux app: its raven-node (raven-linux)", "x86_64-unknown-linux-gnu", "-p raven-node --features raven-node/tor"),
    ("iPhone app engine (scripts/ios/build_xcframework.sh)", "aarch64-apple-ios", "-p raven-client --features tor-embedded"),
)

# Licence files below a crate's top folder, by crate name.
#   add    code that is compiled into the program: the text goes with the crate
#   leave  not what is compiled in: another part of that source tree, or a
#          licence the crate offers and Raven does not take (a top folder
#          file can be left too)
# A file this does not name stops the script, so a new version of a crate
# cannot bring code in without its text.
INSIDE: Dict[str, Dict[str, Tuple[str, ...]]] = {
    # AWS-LC (the TLS provider's C code) and the field arithmetic it takes from fiat-crypto.
    "aws-lc-sys": {"add": ("aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE")},
    # xz: COPYING says liblzma, the only part that is compiled, is under 0BSD;
    # the GNU texts are for its command line tools and build files.
    "liblzma-sys": {
        "add": ("xz/COPYING", "xz/COPYING.0BSD"),
        "leave": ("xz/COPYING.GPLv2", "xz/COPYING.GPLv3", "xz/COPYING.LGPLv2.1"),
    },
    # SQLCipher has a line of its own when it is compiled in (bundled_c below).
    "libsqlite3-sys": {"leave": ("sqlcipher/LICENSE",)},
    # Offered under LGPL-3.0-or-later or MPL-2.0: Raven takes MPL-2.0.
    "priority-queue": {"leave": ("LGPL-3.0-or-later.txt",)},
    # The Unicode tables its source carries.
    "regex-syntax": {"add": ("src/unicode_tables/LICENSE-UNICODE",)},
    "ring": {
        "add": (
            "third_party/fiat/LICENSE",
            "src/polyfill/once_cell/LICENSE-APACHE",
            "src/polyfill/once_cell/LICENSE-MIT",
        )
    },
    # A copy of the spin crate.
    "tracing-core": {"add": ("src/spin/LICENSE",)},
    # Zstandard is offered under BSD or GPL-2.0: Raven takes BSD.
    "zstd-sys": {"add": ("zstd/LICENSE",), "leave": ("zstd/COPYING",)},
}

# A crate offered under several licences of which one is left out above: the one Raven takes.
TAKEN: Dict[str, str] = {"priority-queue": "MPL-2.0"}

# Crates that link or build code that is not Rust, and what that code is:
#   inside  a C library compiled into the program; its texts are the crate's
#           own licence files and what INSIDE adds
#   own     the crate's own C or assembly, under the crate's own licence
#   system  a library of the system the program runs on; none of it ships
#   sqlite, openssl   see bundled_c below
#   none    it only names the library another crate builds
NATIVE: Dict[str, str] = {
    "aws-lc-rs": "none",
    "aws-lc-sys": "inside",
    "liblzma-sys": "inside",
    "libsqlite3-sys": "sqlite",
    "nix": "own",
    "openssl-sys": "openssl",
    "ring": "inside",
    "rustix": "own",
    "signal-hook": "own",
    "zstd-sys": "inside",
    # GTK 4 and the libraries under it (the Linux app).
    "cairo-sys-rs": "system",
    "gdk-pixbuf-sys": "system",
    "gdk4-sys": "system",
    "gio-sys": "system",
    "glib-sys": "system",
    "gobject-sys": "system",
    "graphene-sys": "system",
    "gsk4-sys": "system",
    "gtk4-sys": "system",
    "pango-sys": "system",
}
# A build dependency on one of these means code that is not Rust is built or linked.
NATIVE_BUILD_TOOLS = frozenset(
    ("cc", "cmake", "nasm-rs", "autotools", "cxx-build", "bindgen", "pkg-config", "vcpkg", "system-deps")
)

LICENCE_NAME = re.compile(
    r"^(?:(?:LICEN[CS]E|COPYING|NOTICE|UNLICENSE|COPYRIGHT)(?:[-_.].*)?"
    r"|(?:MIT|Apache-2\.0|MPL-2\.0|BSD-[0-9]-Clause|ISC|Zlib|0BSD|Unicode-3\.0|CC0-1\.0|BSL-1\.0"
    r"|L?GPL-[0-9.]+(?:-only|-or-later)?)(?:\.txt|\.md)?)$",
    re.I,
)
# A file with a licence's name that is code or settings, not a text.
NOT_A_TEXT = (".rs", ".sh", ".py", ".yml", ".yaml", ".toml", ".json", ".c", ".h", ".js")

MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""

SQLITE = """SQLite is in the public domain: https://www.sqlite.org/copyright.html

Its source says:

    The author disclaims copyright to this source code.  In place of
    a legal notice, here is a blessing:

       May you do good and not evil.
       May you find forgiveness for yourself and forgive others.
       May you share freely, never taking more than you give."""

TREE_FORMAT = "{p}|{l}|{r}|{f}"
SELECT_WITH_VALUE = ("-p", "--package", "--features", "-F", "--exclude")
SELECT_ALONE = ("--no-default-features", "--all-features", "--workspace")


class Stop(Exception):
    """The script cannot go on (exit 2): cargo failed, or it was called wrongly."""


class Build:
    """One cargo command of a release: the folder it runs in and what it selects."""

    def __init__(self, manifest_dir: Path, select: str):
        self.manifest_dir = manifest_dir
        self.words = select_words(select)
        self.select = " ".join(self.words)


class Crate:
    def __init__(self, name: str, version: str, source: Optional[str], licence: str, repository: str):
        self.name = name
        self.version = version
        # None: the cargo registry. Else a folder (a path dependency) or an address (git).
        self.source = source
        self.licence = licence
        self.repository = repository
        self.features: Set[str] = set()

    @property
    def key(self) -> Tuple[str, str]:
        return (self.name, self.version)

    @property
    def is_path(self) -> bool:
        return self.source is not None and not re.match(r"^(?:[a-z][a-z0-9+.-]*://|registry )", self.source)


# ── Reading what cargo says ──────────────────────────────────────────────────


def select_words(select: str) -> List[str]:
    """The words of a --select value; only package and feature choices pass."""
    words = shlex.split(select)
    i = 0
    while i < len(words):
        word = words[i]
        if word in SELECT_WITH_VALUE:
            if i + 1 >= len(words):
                raise Stop(f"--select: {word} needs a value")
            i += 2
        elif word in SELECT_ALONE or word.split("=", 1)[0] in ("--package", "--features", "--exclude"):
            i += 1
        else:
            raise Stop(
                f"--select takes the package and feature choice of the cargo build line only, not {word!r} "
                "(-p, --features, --no-default-features, --all-features, --workspace, --exclude)"
            )
    return words


def host_target() -> str:
    try:
        out = subprocess.run(["rustc", "-vV"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise Stop(f"rustc -vV failed ({error}); name the target with --target")
    for line in out.stdout.splitlines():
        if line.startswith("host: "):
            return line[6:].strip()
    raise Stop("rustc -vV names no host; name the target with --target")


def cargo_tree(build: Build, target: str, edges: str) -> str:
    command = ["cargo", "tree", "--locked", "--target", target, *build.words]
    command += ["-e", edges, "--prefix", "none", "--format", TREE_FORMAT]
    try:
        done = subprocess.run(
            command, cwd=build.manifest_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8"
        )
    except OSError as error:
        raise Stop(f"cargo did not start ({error})")
    if done.returncode != 0:
        raise Stop(f"cargo tree failed for {build.select or 'the default packages'} ({target}):\n{done.stderr.strip()}")
    return done.stdout


def parse_tree(text: str) -> Dict[Tuple[str, str, Optional[str]], Crate]:
    """The crates of a `cargo tree --prefix none --format TREE_FORMAT` output."""
    crates: Dict[Tuple[str, str, Optional[str]], Crate] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.endswith(" (*)"):  # printed before: the same crate again
            line = line[:-4]
        parts = line.split("|")
        if len(parts) < 4:
            raise Stop(f"cargo tree wrote a line this script does not know: {line!r}")
        spec, licence, repository, features = parts[0], parts[1], "|".join(parts[2:-1]), parts[-1]
        if spec.endswith(" (proc-macro)"):
            spec = spec[:-13]
        found = re.match(r"^(\S+) v(\S+)(?: \((.+)\))?$", spec)
        if not found:
            raise Stop(f"cargo tree wrote a crate this script does not know: {spec!r}")
        name, version, source = found.groups()
        crate = crates.setdefault((name, version, source), Crate(name, version, source, licence.strip(), repository.strip()))
        crate.features.update(f for f in features.strip().split(",") if f)
    return crates


def registry_folders() -> Dict[str, Path]:
    """name-version -> source folder, for every crate cargo has unpacked."""
    home = Path(os.environ.get("CARGO_HOME") or (Path.home() / ".cargo"))
    found: Dict[str, Path] = {}
    src = home / "registry" / "src"
    if src.is_dir():
        for index in sorted(p for p in src.iterdir() if p.is_dir()):
            for folder in index.iterdir():
                found.setdefault(folder.name, folder)
    return found


# ── A crate's manifest and files ─────────────────────────────────────────────


def read_text(path: Path) -> str:
    """A licence text as it goes into the list: LF lines, no spaces at line ends, no empty lines around it."""
    text = path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def manifest(folder: Path) -> str:
    try:
        return (folder / "Cargo.toml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def package_table(manifest_text: str) -> str:
    found = re.search(r"^\[package\][ \t]*$(.*?)(?=^\[|\Z)", manifest_text, re.S | re.M)
    return found.group(1) if found else ""


def package_key(manifest_text: str, key: str) -> str:
    found = re.search(rf'^{key}\s*=\s*"([^"]*)"', package_table(manifest_text), re.M)
    return found.group(1) if found else ""


def authors(manifest_text: str) -> List[str]:
    found = re.search(r"^authors\s*=\s*\[(.*?)\]", package_table(manifest_text), re.S | re.M)
    names = re.findall(r'"((?:[^"\\]|\\.)*)"', found.group(1)) if found else []
    return [n for n in (re.sub(r"\s*<[^>]*>", "", name).strip() for name in names) if n]


def build_dependencies(manifest_text: str) -> Set[str]:
    names: Set[str] = set()
    listing = False
    for line in manifest_text.splitlines():
        if line.startswith("["):
            table = re.match(
                r"^\[(?:target\.(?:'[^']*'|\"[^\"]*\"|[^\].]+)\.)?build-dependencies(?:\.([A-Za-z0-9_-]+))?\]\s*$", line
            )
            listing = bool(table) and table.group(1) is None
            if table and table.group(1):
                names.add(table.group(1))
        elif listing:
            entry = re.match(r"^([A-Za-z0-9_-]+)(?:\.[A-Za-z0-9_-]+)*\s*=", line)
            if entry:
                names.add(entry.group(1))
    return names


def is_licence_name(name: str) -> bool:
    return bool(LICENCE_NAME.match(name)) and not name.lower().endswith(NOT_A_TEXT)


def copyright_lines(folder: Path) -> List[str]:
    """The copyright lines at the top of a crate's source files (src/ and build.rs)."""
    found: Set[str] = set()
    sources = sorted((folder / "src").rglob("*.rs")) if (folder / "src").is_dir() else []
    if (folder / "build.rs").is_file():
        sources.append(folder / "build.rs")
    for source in sources:
        try:
            with source.open(encoding="utf-8", errors="replace") as handle:
                head = [handle.readline() for _ in range(15)]
        except OSError:
            continue
        for line in head:
            notice = re.match(r"^\s*(?://+!?|/?\*+)\s*(Copyright\b.{3,160}?)\s*$", line)
            if notice:
                found.add(notice.group(1))
    return sorted(found)


def alternatives(expression: str) -> List[FrozenSet[str]]:
    """The ways to meet a licence expression, each a set of licences that all apply
    ("A OR B" is two ways, "A AND B" one). Empty for an expression it cannot read."""
    tokens = re.findall(r"\(|\)|[^\s()]+", expression.replace("/", " OR "))
    position = 0

    def peek() -> str:
        return tokens[position].upper() if position < len(tokens) else ""

    def take() -> str:
        nonlocal position
        position += 1
        return tokens[position - 1]

    def one() -> List[FrozenSet[str]]:
        token = take()
        if token == "(":
            inner = any_of()
            if take() != ")":
                raise ValueError(expression)
            return inner
        if token == ")" or token.upper() in ("OR", "AND", "WITH"):
            raise ValueError(expression)
        if peek() == "WITH":
            take()
            token = f"{token} WITH {take()}"
        return [frozenset([token])]

    def all_of() -> List[FrozenSet[str]]:
        ways = one()
        while peek() == "AND":
            take()
            more = one()
            ways = [left | right for left in ways for right in more]
        return ways

    def any_of() -> List[FrozenSet[str]]:
        ways = all_of()
        while peek() == "OR":
            take()
            ways = ways + all_of()
        return ways

    try:
        ways = any_of()
        if position != len(tokens):
            return []
        return ways
    except (IndexError, ValueError):
        return []


# ── The list ─────────────────────────────────────────────────────────────────


class Listing:
    def __init__(self, target: str, label: str = ""):
        self.target = target
        self.label = label
        self.selections: List[str] = []
        self.entries: List[dict] = []
        self.texts: Dict[str, str] = {}
        self.problems: List[str] = []
        # Folders of node/third_party: Raven's own crates there, and every fork forks.json names.
        self.own_folders: Set[str] = set()
        self.fork_folders: Set[str] = set()
        # Every crate of the two lists as cargo names it, Raven's own too (for verify).
        self.linked: Set[Tuple[str, str]] = set()
        self.build_time: Set[Tuple[str, str]] = set()
        self._crates: Dict[Tuple[str, str, Optional[str]], Crate] = {}
        self._program: Dict[Tuple[str, str, Optional[str]], Crate] = {}
        self._locks: Dict[Tuple[str, str, Optional[str]], str] = {}
        self._apache: Optional[str] = None

    def text_key(self, body: str) -> str:
        key = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
        self.texts.setdefault(key, body)
        return key

    def apache(self) -> str:
        if self._apache is None:
            self._apache = read_text(APACHE_FILE)
        return self._apache

    def add_entry(self, name, version, licence, repository, bodies, part, note="", fork=""):
        keys: List[str] = []
        for body in bodies:
            key = self.text_key(body)
            if key not in keys:
                keys.append(key)
        entry = {
            "name": name,
            "version": version,
            "licence": licence or "see repository",
            "repository": repository,
            "texts": keys,
            "part": part,
        }
        if note:
            entry["note"] = note
        if fork:
            entry["fork"] = fork
        self.entries.append(entry)

    # A crate's licence files.
    def crate_texts(self, crate: Crate, folder: Path) -> List[str]:
        who = f"{crate.name} {crate.version}"
        rule = INSIDE.get(crate.name, {})
        add, leave = rule.get("add", ()), rule.get("leave", ())
        names = sorted(p.name for p in folder.iterdir() if p.is_file() and is_licence_name(p.name))
        named = package_key(manifest(folder), "license-file")
        if named and "/" not in named and (folder / named).is_file() and named not in names:
            names.append(named)
        bodies = [read_text(folder / name) for name in names if name not in leave]
        seen = []
        for root, dirs, files in os.walk(folder):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "target")
            if Path(root) == folder:
                continue
            for name in sorted(files):
                if is_licence_name(name):
                    seen.append((Path(root) / name).relative_to(folder).as_posix())
        for inner in seen:
            if inner in add:
                bodies.append(read_text(folder / inner))
            elif inner not in leave:
                self.problems.append(
                    f"{who} has a licence file this script has no rule for: {inner} "
                    "(say in INSIDE whether its code is compiled in)"
                )
        for inner in add:
            if inner not in seen:
                self.problems.append(f"{who}: INSIDE names {inner}, which is not in the crate")
        return [body for body in bodies if body]

    # The standard texts of a crate that ships no licence file.
    def standard_texts(self, crate: Crate, folder: Path) -> List[str]:
        ways = [way for way in alternatives(crate.licence) if way <= {"MIT", "Apache-2.0"}]
        if not ways:
            return []
        wanted = frozenset().union(*ways)
        bodies = []
        if "MIT" in wanted:
            notices = copyright_lines(folder)
            if not notices:
                holders = ", ".join(authors(manifest(folder))) or f"The {crate.name} authors"
                notices = [f"Copyright (c) {holders}"]
            bodies.append("\n".join(notices) + "\n\n" + MIT)
        if "Apache-2.0" in wanted:
            bodies.append(self.apache())
        return bodies

    def native_check(self, crate: Crate, folder: Path) -> None:
        text = manifest(folder)
        links = package_key(text, "links")
        tools = sorted(build_dependencies(text) & NATIVE_BUILD_TOOLS)
        if (links or tools) and crate.name not in NATIVE:
            why = f"links {links}" if links else f"is built with {', '.join(tools)}"
            self.problems.append(
                f"{crate.name} {crate.version} {why}: code that is not Rust. "
                "Say in NATIVE what it is (and in INSIDE which licence files go with it)"
            )

    # SQLite, SQLCipher and OpenSSL: C code a crate compiles in when its features say so.
    def bundled_c(self, crate: Crate, folder: Path, registry: Dict[str, Path], lock: str) -> None:
        if crate.name == "libsqlite3-sys":
            if any(f.startswith("bundled-sqlcipher") for f in crate.features):
                version = (re.search(r"sqlcipher\.(\d+(?:\.\d+)*)", crate.version) or [None, ""])[1]
                places = [folder.parent / f"sqlcipher-{version}" / "LICENSE", folder / "sqlcipher" / "LICENSE"]
                licence = next((p for p in places if p.is_file()), None)
                if licence is None:
                    self.problems.append(
                        f"SQLCipher is compiled in (libsqlite3-sys {crate.version}), and its LICENSE is in neither "
                        f"third_party/sqlcipher-{version} nor the crate's sqlcipher folder"
                    )
                    return
                self.add_entry(
                    "SQLCipher",
                    version,
                    "BSD-3-Clause",
                    "https://github.com/sqlcipher/sqlcipher",
                    [read_text(licence), "SQLCipher is built on SQLite and carries its source.\n\n" + SQLITE],
                    "program",
                    note="C code compiled in by libsqlite3-sys.",
                )
            elif crate.features & {"bundled", "bundled-windows"}:
                version = ""
                header = folder / "sqlite3" / "sqlite3.h"
                if header.is_file():
                    with header.open(encoding="utf-8", errors="replace") as handle:
                        found = re.search(r'#define SQLITE_VERSION\s+"([0-9.]+)"', handle.read(400_000))
                    version = found.group(1) if found else ""
                self.add_entry(
                    "SQLite",
                    version,
                    "Public domain",
                    "https://www.sqlite.org",
                    [SQLITE],
                    "program",
                    note="C code compiled in by libsqlite3-sys.",
                )
        if crate.name == "openssl-sys" and "vendored" in crate.features:
            found = re.search(r'\[\[package\]\]\nname = "openssl-src"\nversion = "([^"]+)"', lock)
            source = registry.get(f"openssl-src-{found.group(1)}") if found else None
            licence = source / "openssl" / "LICENSE.txt" if source else None
            if licence is None or not licence.is_file():
                self.problems.append(
                    "OpenSSL is compiled in (openssl-sys feature vendored), and openssl/LICENSE.txt of the "
                    "openssl-src crate in Cargo.lock is not in the cargo registry (cargo fetch --locked)"
                )
                return
            self.add_entry(
                "OpenSSL",
                found.group(1).split("+")[-1],
                "Apache-2.0",
                "https://github.com/openssl/openssl",
                [read_text(licence)],
                "program",
                note="C code compiled in by openssl-sys (openssl-src).",
            )

    def add_crate(self, crate: Crate, part: str, registry: Dict[str, Path], lock: str) -> None:
        who = f"{crate.name} {crate.version}"
        note = fork = ""
        if crate.source is None:
            folder = registry.get(f"{crate.name}-{crate.version}")
            if folder is None:
                self.problems.append(f"{who}: its source is not in the cargo registry (cargo fetch --locked)")
                return
        elif crate.is_path:
            parts = [p for p in re.split(r"[\\/]+", crate.source) if p]
            if "third_party" not in parts[:-1]:
                return  # Raven's own crate
            folder = Path(crate.source)
            forks, own = third_party_record(folder.parent)
            self.fork_folders |= forks
            self.own_folders |= own
            if folder.name in own:
                return
            if folder.name not in forks:
                self.problems.append(
                    f"{who} is built from third_party/{folder.name}, which forks.json beside it does not name"
                )
                return
            fork = folder.name
            note = f"With a change for Raven: the source is in node/third_party/{fork} of raven-core."
        else:
            self.problems.append(f"{who} comes from {crate.source}: this script has no rule for such a source")
            return
        bodies = self.crate_texts(crate, folder) or self.standard_texts(crate, folder)
        if not bodies:
            self.problems.append(
                f"{who} ({crate.licence or 'no licence named'}) has no licence text: no licence file in the "
                "crate, and no standard text fits its licence"
            )
        self.native_check(crate, folder)
        if crate.name in TAKEN:
            note = f"Offered under either licence. Raven takes it under {TAKEN[crate.name]}."
        self.add_entry(crate.name, crate.version, crate.licence, crate.repository, bodies, part, note, fork)
        if part == "program":
            self.bundled_c(crate, folder, registry, lock)

    def add_build(self, build: Build, full: str, linked: str, lock: str) -> None:
        """One cargo command of the release: `full` is its tree with normal edges, `linked` the same without macro crates."""
        self.selections.append(build.select)
        in_program = parse_tree(linked)
        everything = parse_tree(full)
        missing = sorted(set(in_program) - set(everything))
        if missing:
            raise Stop(f"cargo names crates as compiled that its full tree does not have: {missing[:5]}")
        for key, crate in everything.items():
            if key not in self._crates:
                self._crates[key] = crate
                self._locks[key] = lock
        for key, crate in in_program.items():
            # The features of the copy that is compiled for the target decide what C code is built.
            if key in self._program:
                self._program[key].features |= crate.features
            else:
                self._program[key] = crate
                self._locks[key] = lock

    def finish(self, registry: Dict[str, Path]) -> None:
        for key in sorted(self._crates, key=lambda k: (k[0].lower(), k[1], k[2] or "")):
            crate = self._program.get(key) or self._crates[key]
            part = "program" if key in self._program else "build"
            (self.linked if part == "program" else self.build_time).add(crate.key)
            self.add_crate(crate, part, registry, self._locks[key])
        self.build_time -= self.linked
        if self._program:
            self.add_entry(
                "Rust standard library",
                "",
                "MIT OR Apache-2.0",
                "https://github.com/rust-lang/rust",
                ["Copyright (c) The Rust Project Contributors\n\n" + MIT, self.apache()],
                "program",
                note="Compiled into every Rust program by the Rust toolchain. The notices of its own parts are "
                "in that toolchain: share/doc/rust/COPYRIGHT-library.html.",
            )
        self.entries.sort(key=lambda e: (e["part"] != "program", e["name"].lower(), e["version"]))
        used = [key for entry in self.entries for key in entry["texts"]]
        self.texts = {key: self.texts[key] for key in dict.fromkeys(used)}

    # ── Output ──

    def as_data(self) -> dict:
        return {
            "note": "Third party software in this release of Raven, with its licence texts.",
            "label": self.label,
            "target": self.target,
            "builds": self.selections,
            # Forks of this source that are not in this release (scan: none of their code may be in it).
            "other_forks": sorted(self.fork_folders - {e["fork"] for e in self.entries if e.get("fork")}),
            "crates": self.entries,
            "texts": self.texts,
        }

    def as_text(self) -> str:
        number = {key: n for n, key in enumerate(self.texts, 1)}
        program = [e for e in self.entries if e["part"] == "program"]
        build = [e for e in self.entries if e["part"] != "program"]
        rule = "-" * 72
        out = ["Third party software in this release of Raven", "=" * 45, ""]
        if self.label:
            out.append(self.label)
        out += [
            f"Target: {self.target}",
            "",
            "Raven is free software under the GNU Affero General Public License (see",
            "the files LICENSE and NOTICE). Its programs also hold software of other",
            "authors. This file names each piece, the licence it comes under and where",
            "its source is, and gives the licence texts.",
            "",
            f"  In the programs:     {len(program)}",
            f"  Used to build them:  {len(build)}",
            f"  Licence texts:       {len(self.texts)}",
            "",
            "The list is what cargo compiles for this target, read from Cargo.lock by",
            "scripts/release/third_party_licences.py of raven-core, for",
        ]
        out += [f"  cargo build {select}".rstrip() for select in self.selections]
        out += ["", "A number in [brackets] is a text in the last part of this file.", ""]

        def lines(entries: List[dict]) -> List[str]:
            block = []
            for e in entries:
                block.append(f"{e['name']} {e['version']}".rstrip())
                block.append(f"    Licence: {e['licence']}")
                if e["repository"]:
                    block.append(f"    Source:  {e['repository']}")
                block.append("    Texts:   " + " ".join(f"[{number[key]}]" for key in e["texts"]))
                if e.get("note"):
                    block += textwrap.wrap(e["note"], 76, initial_indent="    Note:    ", subsequent_indent="             ")
                block.append("")
            return block

        out += ["", "IN THE PROGRAMS", rule, ""] + lines(program)
        if build:
            out += [
                "",
                "USED TO BUILD THEM",
                rule,
                "",
                "Macro crates and what they are made of. They write code while Raven is",
                "compiled; they are not in the programs themselves.",
                "",
            ] + lines(build)
        out += ["", "LICENCE TEXTS", rule]
        for key, body in self.texts.items():
            out += ["", f"[{number[key]}]", "", body, "", rule]
        return "\n".join(out) + "\n"


def third_party_record(third_party: Path) -> Tuple[Set[str], Set[str]]:
    """(the forks, Raven's own folders) of a third_party folder, as its forks.json says. A raven-core from
    before November 2026 has no forks.json: there a crate of third_party is Raven's own when its manifest
    gives Raven's licence (or the workspace's), and another author's crate with a change otherwise."""
    if not (third_party / "forks.json").is_file():
        forks: Set[str] = set()
        own: Set[str] = set()
        folders = sorted(p for p in third_party.iterdir() if (p / "Cargo.toml").is_file()) if third_party.is_dir() else []
        for folder in folders:
            licence = package_key(manifest(folder), "license")
            (own if licence in ("", "AGPL-3.0-or-later") else forks).add(folder.name)
        return forks, own
    try:
        record = json.loads((third_party / "forks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set(), set()

    def names(key: str) -> Set[str]:
        return {str(item.get("path", "")).rstrip("/").rsplit("/", 1)[-1] for item in record.get(key, [])} - {""}

    return names("forks"), names("not_forks")


def make_listing(
    builds: Sequence[Build],
    target: str,
    label: str = "",
    tree: Callable[[Build, str, str], str] = cargo_tree,
    registry: Optional[Dict[str, Path]] = None,
) -> Listing:
    listing = Listing(target, label)
    trees = [(b, tree(b, target, "normal"), tree(b, target, "no-build,no-dev,no-proc-macro")) for b in builds]
    registry = registry_folders() if registry is None else registry  # after cargo has unpacked what it read
    for build, full, linked in trees:
        try:
            lock = (build.manifest_dir / "Cargo.lock").read_text(encoding="utf-8")
        except OSError:
            lock = ""
        listing.add_build(build, full, linked, lock)
        listing.fork_folders |= third_party_record(build.manifest_dir / "third_party")[0]
    listing.finish(registry)
    return listing


def report(listing: Listing, name: str) -> bool:
    program = sum(1 for e in listing.entries if e["part"] == "program")
    build = len(listing.entries) - program
    for problem in listing.problems:
        print(f"third_party_licences: {name}: {problem}", file=sys.stderr)
    state = "FAIL" if listing.problems else "ok"
    print(
        f"{state}: {name}: {program} in the programs, {build} used to build them, "
        f"{len(listing.texts)} licence texts, {len(listing.problems)} problems"
    )
    return not listing.problems


# ── verify: the list against cargo's unit graph ──────────────────────────────


def unit_package(package_id: str) -> Tuple[str, str]:
    """(name, version) of a cargo package id, in either of the forms cargo has written them."""
    if "#" not in package_id:  # name version (source)
        name, version = package_id.split(" ")[:2]
        return name, version
    address, fragment = package_id.split("#", 1)
    if "@" in fragment:
        name, version = fragment.rsplit("@", 1)
        return name, version
    return address.rstrip("/").rsplit("/", 1)[-1], fragment


def unit_graph(build: Build, target: str) -> Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """(crates compiled for the target, crates compiled for the build machine) of a cargo build."""
    command = ["cargo", "build", "--locked", "--unit-graph", "-Z", "unstable-options", "--target", target, *build.words]
    done = subprocess.run(
        command,
        cwd=build.manifest_dir,
        env=dict(os.environ, RUSTC_BOOTSTRAP="1"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
    )
    if done.returncode != 0:
        raise Stop(f"cargo build --unit-graph failed for {build.select} ({target}):\n{done.stderr.strip()}")
    for_target: Set[Tuple[str, str]] = set()
    for_host: Set[Tuple[str, str]] = set()
    for unit in json.loads(done.stdout)["units"]:
        kinds = unit["target"]["kind"]
        if unit["mode"] != "build" or "custom-build" in kinds:
            continue  # a build script, or its run
        package = unit_package(unit["pkg_id"])
        if unit.get("platform") == target and "proc-macro" not in kinds:
            for_target.add(package)
        else:
            for_host.add(package)
    return for_target, for_host


def verify(builds: Sequence[Build], target: str, name: str) -> bool:
    listing = make_listing(builds, target)
    for_target: Set[Tuple[str, str]] = set()
    for_host: Set[Tuple[str, str]] = set()
    for build in builds:
        compiled, tools = unit_graph(build, target)
        for_target |= compiled
        for_host |= tools
    problems = []
    for crate in sorted(for_target - listing.linked):
        problems.append(f"cargo compiles {crate[0]} {crate[1]} for the target and the list does not have it")
    for crate in sorted(listing.linked - for_target):
        problems.append(f"the list says {crate[0]} {crate[1]} is in the programs and cargo does not compile it for the target")
    for crate in sorted(listing.build_time - for_host):
        problems.append(f"the list says {crate[0]} {crate[1]} is used to build and cargo does not build it")
    for problem in problems:
        print(f"third_party_licences: {name}: {problem}", file=sys.stderr)
    state = "FAIL" if problems else "ok"
    print(
        f"{state}: {name}: cargo compiles {len(for_target)} crates for {target} and the list has {len(listing.linked)} "
        f"in the programs; {len(listing.build_time)} used to build them"
    )
    return not problems


# ── scan: the list against the programs ──────────────────────────────────────

CRATE_PATH = re.compile(
    rb"registry[/\\]src[/\\][^/\\\x00-\x1f]{1,80}[/\\]"
    rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63})-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]{0,40})?)[/\\]"
)
FORK_PATH = re.compile(rb"third_party[/\\]([A-Za-z0-9_.+-]{1,80})[/\\]")


def named_in(path: Path) -> Tuple[Set[Tuple[str, str]], Set[str]]:
    """(crates of the cargo registry, folders named third_party/<folder>) whose source files a program names.
    cargo compiles the forks by their path from node/, so their folder is all a program has of them; a crate
    with a third_party folder of its own (aws-lc-sys) gives names here too."""
    if path.stat().st_size == 0:
        return set(), set()
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        crates = {(m.group(1).decode(), m.group(2).decode()) for m in CRATE_PATH.finditer(data)}
        folders = {m.group(1).decode() for m in FORK_PATH.finditer(data)}
    return crates, folders


def scan(list_file: Path, programs: Sequence[Path], at_least: int) -> bool:
    data = json.loads(list_file.read_text(encoding="utf-8"))
    listed = {(c["name"], c["version"]) for c in data["crates"]}
    forks = {c["fork"] for c in data["crates"] if c.get("fork")}
    other_forks = set(data.get("other_forks", []))
    ok = True
    found_all: Set[Tuple[str, str]] = set()
    for program in programs:
        crates, folders = named_in(program)
        found_all |= crates
        unlisted = sorted(crates - listed)
        for name, version in unlisted[:20]:
            print(f"third_party_licences: {program.name} holds {name} {version}, which the list does not have", file=sys.stderr)
        if len(unlisted) > 20:
            print(f"third_party_licences: {program.name}: and {len(unlisted) - 20} more crates", file=sys.stderr)
        ok = ok and not unlisted
        for folder in sorted(folders & other_forks):
            print(
                f"third_party_licences: {program.name} holds code of node/third_party/{folder}, which the list does not have",
                file=sys.stderr,
            )
            ok = False
        print(f"{program.name}: names {len(crates)} crates of the registry and {len(folders & forks)} of node/third_party")
    if len(found_all) < at_least:
        print(
            f"third_party_licences: the programs name {len(found_all)} crates, fewer than {at_least}: "
            "are these the release programs?",
            file=sys.stderr,
        )
        ok = False
    print(f"{'ok' if ok else 'FAIL'}: {len(found_all)} crates named in {len(programs)} programs, {len(listed)} in the list")
    return ok


# ── Self-test ────────────────────────────────────────────────────────────────


def self_test() -> int:
    failures: List[str] = []

    def expect(condition: bool, what: str) -> None:
        if not condition:
            failures.append(what)

    # Licence expressions.
    ways = alternatives
    expect(ways("MIT OR Apache-2.0") == [frozenset(["MIT"]), frozenset(["Apache-2.0"])], "MIT OR Apache-2.0")
    expect(ways("MIT/Apache-2.0") == ways("MIT OR Apache-2.0"), "the old spelling with a slash")
    expect(ways("MIT AND BSD-3-Clause") == [frozenset(["MIT", "BSD-3-Clause"])], "AND is one way")
    expect(
        ways("(MIT OR Apache-2.0) AND Unicode-3.0")
        == [frozenset(["MIT", "Unicode-3.0"]), frozenset(["Apache-2.0", "Unicode-3.0"])],
        "brackets",
    )
    expect(
        ways("Apache-2.0 WITH LLVM-exception OR MIT") == [frozenset(["Apache-2.0 WITH LLVM-exception"]), frozenset(["MIT"])],
        "WITH stays with its licence",
    )
    expect(ways("MIT OR") == [] and ways("(MIT") == [] and ways("") == [], "a broken expression is no way")

    # --select takes package and feature choices only.
    expect(select_words("-p a --features x/y,z") == ["-p", "a", "--features", "x/y,z"], "a selection")
    for refused in ("--release", "--target x", "-p", "--features a; rm"):
        try:
            select_words(refused)
            failures.append(f"--select took {refused!r}")
        except Stop:
            pass

    # Manifests.
    text = (
        '[package]\nname = "x"\nlinks = "z"\nauthors = [\n    "Ada <a@example.org>",\n    "Bo",\n]\n'
        '[dependencies]\nlinks = "no"\n[build-dependencies.cc]\nversion = "1"\n'
        "[target.'cfg(unix)'.build-dependencies]\ncmake = \"0.1\"\npkg-config = { version = \"0.3\" }\n[features]\nvcpkg = []\n"
    )
    expect(package_key(text, "links") == "z", "links of the package table only")
    expect(authors(text) == ["Ada", "Bo"], "authors without their addresses")
    expect(build_dependencies(text) == {"cc", "cmake", "pkg-config"}, f"build dependencies: {build_dependencies(text)}")
    expect(is_licence_name("LICENSE-MIT") and is_licence_name("COPYING") and is_licence_name("MPL-2.0.txt"), "licence names")
    expect(is_licence_name("license-apache-2.0") and is_licence_name("LICENSE.BSD-3-Clause"), "more licence names")
    expect(not is_licence_name("license.yml") and not is_licence_name("copying.rs"), "code is no licence text")
    expect(not is_licence_name("README.md") and not is_licence_name("AUTHORS"), "other files")
    expect(unit_package("registry+https://github.com/rust-lang/crates.io-index#serde@1.0.2") == ("serde", "1.0.2"), "unit id")
    expect(unit_package("path+file:///w/node/crates/ash#0.1.1") == ("ash", "0.1.1"), "unit id of a path crate")
    expect(unit_package("path+file:///w/third_party/x-raven#x@0.3.8+r") == ("x", "0.3.8+r"), "unit id with a name")
    expect(unit_package("serde 1.0.2 (registry+https://github.com/rust-lang/crates.io-index)") == ("serde", "1.0.2"), "old unit id")

    # The standard text is the one apache.org publishes.
    apache = hashlib.sha256(APACHE_FILE.read_bytes()).hexdigest()
    expect(apache == APACHE_SHA256, f"licences/Apache-2.0.txt is not the published text ({apache})")

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        registry_root = root / "cargo" / "registry" / "src" / "index.example-0000"
        work = root / "work" / "node"

        def crate(name: str, files: Dict[str, str], manifest_more: str = "", base: Optional[Path] = None) -> Path:
            folder = (base or registry_root) / name
            (folder / "src").mkdir(parents=True)
            (folder / "Cargo.toml").write_text(f'[package]\nname = "x"\nversion = "1.0.0"\n{manifest_more}', encoding="utf-8")
            for rel, body in files.items():
                (folder / rel).parent.mkdir(parents=True, exist_ok=True)
                (folder / rel).write_text(body, encoding="utf-8")
            return folder

        crate("with-file-1.0.0", {"LICENSE-MIT": "Copyright (c) A\r\n\r\nMIT words  \r\n", "LICENSE-APACHE": "Apache words\n"})
        crate("twin-2.0.0", {"LICENSE-MIT": "Copyright (c) A\n\nMIT words\n"})
        crate("no-file-0.3.0", {"src/lib.rs": "// Copyright 2020 Parity\n//\n// Permission ...\nfn x() {}\n"})
        crate("no-file-authors-0.3.1", {}, 'authors = ["The Tor Project, Inc.", "Nick <n@example.org>"]\n')
        crate("no-file-nobody-0.3.2", {})
        crate("no-text-0.4.0", {})
        crate("half-0.4.1", {})
        crate("deep-0.5.0", {"LICENSE": "deep top\n", "vendor/zlib/LICENSE": "zlib inside\n", ".github/LICENSE": "hidden\n"})
        crate("zstd-sys-2.0.0", {"LICENSE": "bindings\n", "zstd/LICENSE": "zstd BSD\n", "zstd/COPYING": "GPL words\n"})
        crate("regex-syntax-0.8.0", {"LICENSE-MIT": "regex\n"})
        crate("priority-queue-2.0.0", {"MPL-2.0.txt": "MPL words\n", "LGPL-3.0-or-later.txt": "LGPL words\n"})
        crate("newsys-0.1.0", {"LICENSE": "newsys\n"}, 'links = "new"\n')
        crate("ccuser-0.1.0", {"LICENSE": "ccuser\n"}, "[build-dependencies.cc]\nversion = \"1\"\n")
        crate("glib-sys-0.20.0", {"LICENSE": "glib-sys\n"}, 'links = "glib-2.0"\n[build-dependencies.system-deps]\nversion = "7"\n')
        crate("derive-1.0.0", {"LICENSE": "derive\n"})
        crate("syn-2.0.0", {"LICENSE": "syn\n"})
        crate("openssl-sys-0.9.0", {"LICENSE-MIT": "openssl-sys\n"}, 'links = "openssl"\n')
        crate("openssl-src-300.6.1+3.6.3", {"LICENSE-MIT": "src\n", "openssl/LICENSE.txt": "OpenSSL Apache words\n"})
        third = work / "third_party"
        fork = crate("arti-client-0.47.0-raven", {}, 'authors = ["The Tor Project, Inc."]\n', base=third)
        sqlite = crate(
            "libsqlite3-sys-raven",
            {"LICENSE": "rusqlite MIT\n", "sqlcipher/LICENSE": "inner copy\n", "sqlite3/sqlite3.h": '#define SQLITE_VERSION        "3.53.2"\n'},
            'links = "sqlite3"\n',
            base=third,
        )
        guard = crate("raven-sqlcipher-profile-guard", {}, base=third)
        stranger = crate("stranger-1.0.0", {"LICENSE": "x\n"}, base=third)
        (third / "sqlcipher-4.17.0").mkdir()
        (third / "sqlcipher-4.17.0" / "LICENSE").write_text("Copyright (c) 2025, ZETETIC LLC\n", encoding="utf-8")
        (third / "forks.json").write_text("not json", encoding="utf-8")
        expect(third_party_record(third) == (set(), set()), "a forks.json that cannot be read names nothing")
        (third / "forks.json").write_text(
            json.dumps(
                {
                    "forks": [
                        {"path": "node/third_party/arti-client-0.47.0-raven"},
                        {"path": "node/third_party/libsqlite3-sys-raven"},
                        {"path": "node/third_party/secret-service-2.0.2-raven-noprompt"},
                    ],
                    "not_forks": [{"path": "node/third_party/raven-sqlcipher-profile-guard"}],
                }
            ),
            encoding="utf-8",
        )
        own = work / "crates" / "raven-core"
        own.mkdir(parents=True)
        (work / "Cargo.lock").write_text('[[package]]\nname = "openssl-src"\nversion = "300.6.1+3.6.3"\n', encoding="utf-8")
        registry = {p.name: p for p in registry_root.iterdir()}
        sqlite_version = "0.38.2+raven.sqlcipher.4.17.0"

        def tree_of(rows: Sequence[Tuple[str, str, str]]) -> str:
            return "".join(f"{spec}|{licence}|https://example.org/{spec.split()[0]}|{features}\n" for spec, licence, features in rows)

        def listing_of(linked_rows, macro_rows=(), target="x86_64-unknown-linux-gnu") -> Listing:
            linked = tree_of(linked_rows)
            full = linked + tree_of(macro_rows)
            build = Build(work, "-p raven-node")
            return make_listing([build], target, "Test", lambda b, t, edges: full if edges == "normal" else linked, registry)

        good_rows = [
            (f"raven-core v0.1.1 ({own})", "AGPL-3.0-or-later", ""),
            ("with-file v1.0.0", "MIT OR Apache-2.0", "default,std"),
            ("with-file v1.0.0", "MIT OR Apache-2.0", "alloc (*)"),
            ("twin v2.0.0", "MIT", ""),
            ("no-file v0.3.0", "MIT", ""),
            ("no-file-authors v0.3.1", "MIT OR Apache-2.0", ""),
            ("no-file-nobody v0.3.2", "Zlib OR Apache-2.0 OR MIT", ""),
            ("zstd-sys v2.0.0", "BSD-3-Clause", ""),
            ("priority-queue v2.0.0", "LGPL-3.0-or-later OR MPL-2.0", ""),
            ("glib-sys v0.20.0", "MIT", ""),
            (f"arti-client v0.47.0 ({fork})", "MIT OR Apache-2.0", ""),
            (f"libsqlite3-sys v{sqlite_version} ({sqlite})", "MIT", "bundled,bundled_bindings,cc,default"),
            (f"raven-sqlcipher-profile-guard v0.1.0 ({guard})", "AGPL-3.0-or-later", ""),
        ]
        macro_rows = [("derive v1.0.0 (proc-macro)", "MIT", ""), ("syn v2.0.0", "MIT", "full")]
        good = listing_of(good_rows, macro_rows)
        expect(good.problems == [], f"a release with every text has no problem: {good.problems}")
        by_name = {e["name"]: e for e in good.entries}
        names = [e["name"] for e in good.entries]
        expect("raven-core" not in by_name and "raven-sqlcipher-profile-guard" not in by_name, "Raven's own crates are not listed")
        expect(good.as_data()["other_forks"] == ["secret-service-2.0.2-raven-noprompt"], "the forks that are not in this release")
        expect(by_name["priority-queue"].get("note", "").endswith("Raven takes it under MPL-2.0."), "the licence Raven takes is said")
        expect(names.count("with-file") == 1, "a crate cargo prints twice is listed once")
        expect(len(by_name["with-file"]["texts"]) == 2, "both licence files of a crate")
        expect(by_name["twin"]["texts"] == by_name["with-file"]["texts"][1:], "the same text is kept once (CRLF and spaces at line ends aside)")
        text_of = lambda name: [good.texts[k] for k in by_name[name]["texts"]]  # noqa: E731
        expect(text_of("no-file")[0].startswith("Copyright 2020 Parity\n\nPermission is hereby granted"), "MIT with the source's copyright line")
        expect(len(text_of("no-file")) == 1, "MIT alone gets no Apache text")
        expect(text_of("no-file-authors")[0].startswith("Copyright (c) The Tor Project, Inc., Nick\n\n"), "MIT with the authors")
        expect(text_of("no-file-authors")[1].lstrip().startswith("Apache License"), "and the Apache text")
        expect(text_of("no-file-nobody")[0].startswith("Copyright (c) The no-file-nobody authors"), "MIT with no author named")
        expect(text_of("zstd-sys") == ["bindings", "zstd BSD"], f"INSIDE adds and leaves: {text_of('zstd-sys')}")
        expect(text_of("priority-queue") == ["MPL words"], "the licence Raven does not take is left out")
        expect(by_name["arti-client"].get("fork") == "arti-client-0.47.0-raven", "a fork names its folder")
        expect("change for Raven" in by_name["arti-client"].get("note", ""), "a fork says it is changed")
        expect(by_name["SQLite"]["version"] == "3.53.2" and "public domain" in text_of("SQLite")[0], "SQLite and its version")
        expect("SQLCipher" not in by_name and "OpenSSL" not in by_name, "no SQLCipher and no OpenSSL unless compiled in")
        expect(text_of("libsqlite3-sys") == ["rusqlite MIT"], "the fork's own text, without the inner SQLCipher copy")
        expect(by_name["Rust standard library"]["part"] == "program", "the Rust standard library is listed")
        expect(by_name["derive"]["part"] == "build" and by_name["syn"]["part"] == "build", "macro crates are the second list")
        expect(by_name["twin"]["part"] == "program", "the rest is the first list")
        expect(good.linked >= {("raven-core", "0.1.1"), ("twin", "2.0.0")} and ("syn", "2.0.0") in good.build_time, "what verify compares")
        text = good.as_text()
        again = listing_of(good_rows, macro_rows).as_text()
        expect(text == again, "the same input gives the same file")
        expect(str(root) not in text and str(Path.home()) not in text, "no folder of this computer in the file")
        expect(text.endswith("\n") and "\r" not in text, "LF lines")
        expect("IN THE PROGRAMS" in text and "USED TO BUILD THEM" in text and "LICENCE TEXTS" in text, "the three parts")
        expect(text.index("twin 2.0.0") < text.index("USED TO BUILD THEM") < text.index("syn 2.0.0"), "each crate in its part")
        data = good.as_data()
        expect(set(data) >= {"note", "crates", "texts", "target", "other_forks"}, "the data form")
        expect(all(set(c) >= {"name", "version", "licence", "repository", "texts", "part"} for c in data["crates"]), "each crate's fields")
        expect(all(k in data["texts"] for c in data["crates"] for k in c["texts"]) and all(c["texts"] for c in data["crates"]), "every crate has its texts")
        expect(sorted(data["texts"]) == sorted({k for c in data["crates"] for k in c["texts"]}), "no text without a crate")

        # A crate in the programs of one build and a macro crate's part in another is in the programs.
        both = Listing("t")
        row = tree_of([("syn v2.0.0", "MIT", "")])
        both.add_build(Build(work, "-p a"), row, "", "")
        both.add_build(Build(work, "-p b"), row, row, "")
        both.finish(registry)
        expect([e["part"] for e in both.entries if e["name"] == "syn"] == ["program"], "in the programs wins over used to build")

        def problems_of(rows) -> str:
            return "\n".join(listing_of(rows).problems)

        expect("no-text 0.4.0 (Zlib) has no licence text" in problems_of([("no-text v0.4.0", "Zlib", "")]), "a crate without a text stops the script")
        expect("half 0.4.1" in problems_of([("half v0.4.1", "MIT AND BSD-3-Clause", "")]), "half an AND is no text")
        expect("has no licence text" in problems_of([("no-text v0.4.0", "", "")]), "no licence named")
        expect("not in the cargo registry" in problems_of([("gone v9.9.9", "MIT", "")]), "a crate whose source is missing")
        deep = problems_of([("deep v0.5.0", "MIT", "")])
        expect("deep 0.5.0 has a licence file this script has no rule for: vendor/zlib/LICENSE" in deep, f"a licence file deeper inside: {deep}")
        expect(".github" not in deep, "hidden folders are not searched")
        expect("INSIDE names src/unicode_tables/LICENSE-UNICODE" in problems_of([("regex-syntax v0.8.0", "MIT", "")]), "a rule whose file is gone")
        expect("newsys 0.1.0 links new" in problems_of([("newsys v0.1.0", "MIT", "")]), "an unknown crate that links a library")
        expect("ccuser 0.1.0 is built with cc" in problems_of([("ccuser v0.1.0", "MIT", "")]), "an unknown crate built with cc")
        expect("forks.json beside it does not name" in problems_of([(f"stranger v1.0.0 ({stranger})", "MIT", "")]), "a folder of third_party forks.json does not name")
        expect("no rule for such a source" in problems_of([("spqr v1.0.0 (https://example.org/x?rev=1#1)", "MIT", "")]), "a git dependency")

        # A raven-core from before forks.json: the licence in the manifest says whose crate it is.
        old_core = root / "old" / "node" / "third_party"
        old_fork = crate("saturating-time-0.5.0-raven", {"LICENSE-MIT": "saturating MIT\n"}, 'license = "MIT OR Apache-2.0"\n', base=old_core)
        old_own = crate("raven-guard", {}, 'license = "AGPL-3.0-or-later"\n', base=old_core)
        crate("unused-fork-1.0.0-raven", {"LICENSE": "x\n"}, 'license = "MIT"\n', base=old_core)
        old = listing_of(
            [(f"saturating-time v0.5.0 ({old_fork})", "MIT OR Apache-2.0", ""), (f"raven-guard v0.1.0 ({old_own})", "AGPL-3.0-or-later", "")]
        )
        old_names = {e["name"]: e for e in old.entries}
        expect(old.problems == [] and "raven-guard" not in old_names, f"without forks.json Raven's own crate is not listed: {old.problems}")
        expect(old_names.get("saturating-time", {}).get("fork") == "saturating-time-0.5.0-raven", "and another author's crate is")
        others = old.as_data()["other_forks"]
        expect("unused-fork-1.0.0-raven" in others and "saturating-time-0.5.0-raven" not in others, f"with the forks that are not in the release: {others}")

        lab_rows = [
            (f"libsqlite3-sys v{sqlite_version} ({sqlite})", "MIT", "bundled,bundled-sqlcipher,bundled-sqlcipher-vendored-openssl,cc"),
            ("openssl-sys v0.9.0", "MIT", "vendored"),
        ]
        lab = listing_of(lab_rows)
        lab_names = {e["name"]: e for e in lab.entries}
        expect(lab.problems == [], f"the lab build has every text: {lab.problems}")
        expect("SQLCipher" in lab_names and lab_names["SQLCipher"]["version"] == "4.17.0", "SQLCipher when it is compiled in")
        expect("SQLite" not in lab_names, "then no line for plain SQLite")
        expect("ZETETIC" in lab.texts[lab_names["SQLCipher"]["texts"][0]], "with Zetetic's text")
        expect(lab_names.get("OpenSSL", {}).get("version") == "3.6.3", "OpenSSL when it is compiled in")
        expect(lab.texts[lab_names["OpenSSL"]["texts"][0]] == "OpenSSL Apache words", "with its own text")
        (third / "sqlcipher-4.17.0" / "LICENSE").unlink()
        (sqlite / "sqlcipher" / "LICENSE").unlink()
        expect("SQLCipher is compiled in" in "\n".join(listing_of(lab_rows).problems), "SQLCipher without its LICENSE stops the script")
        system_openssl = listing_of([("openssl-sys v0.9.0", "MIT", "")])
        expect(system_openssl.problems == [] and "OpenSSL" not in {e["name"] for e in system_openssl.entries}, "the system's OpenSSL is not listed")

        # scan
        list_file = root / "list.json"
        list_file.write_text(json.dumps(good.as_data()), encoding="utf-8")
        inside = root / "program"
        inside.write_bytes(
            b"\x00panicked at /cargo/registry/src/index.crates.io-1949cf8c6b5b557f/twin-2.0.0/src/lib.rs:1\x00"
            b"C:\\x\\.cargo\\registry\\src\\index.crates.io-1949cf8c6b5b557f\\zstd-sys-2.0.0\\zstd\\lib\\x.c\x00"
            b"errorthird_party/arti-client-0.47.0-raven/src/client.rs\x00"
            b"/cargo/registry/src/i/aws-lc-sys-0.1.0/aws-lc/third_party/fiat/p256.h"
        )
        crates, folders = named_in(inside)
        expect(("twin", "2.0.0") in crates and ("zstd-sys", "2.0.0") in crates, f"paths with either slash: {crates}")
        expect(folders == {"arti-client-0.47.0-raven", "fiat"}, f"folders named third_party/<folder>: {folders}")
        with open(os.devnull, "w") as quiet:
            saved = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = quiet
            try:
                scan_empty = scan(list_file, [inside], 5)
                inside.write_bytes(
                    b"/cargo/registry/src/i/twin-2.0.0/src/lib.rs\x00third_party/arti-client-0.47.0-raven/a.rs"
                    b"\x00/cargo/registry/src/i/twin-2.0.0/vendor/third_party/fiat/p256.h"
                )
                scan_good = scan(list_file, [inside], 1)
                outside = root / "other"
                outside.write_bytes(b"/cargo/registry/src/i/unlisted-crate-3.1.4-beta.1/src/lib.rs")
                scan_bad = scan(list_file, [inside, outside], 1)
                outside.write_bytes(b"third_party\\secret-service-2.0.2-raven-noprompt\\src\\x.rs")
                scan_fork = scan(list_file, [outside], 0)
                (root / "empty").write_bytes(b"")
                scan_nothing = scan(list_file, [root / "empty"], 0)
            finally:
                sys.stdout, sys.stderr = saved
        expect(scan_good, "a program that names listed crates passes (another crate's own third_party folder aside)")
        expect(not scan_empty, "an unlisted crate (aws-lc-sys here) fails, and so do too few crates")
        expect(not scan_bad, "a program that names an unlisted crate fails")
        expect(not scan_fork, "a program with a fork the list does not have fails")
        expect(scan_nothing, "an empty file names nothing")
        expect(named_in(outside)[1] == {"secret-service-2.0.2-raven-noprompt"}, "the fork folder's whole name")

    # The release scripts of this checkout give the selection their cargo build line has.
    for script, problem in release_script_problems():
        failures.append(f"{script}: {problem}")

    for failure in failures:
        print(f"FAIL: self-test: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("third_party_licences self-test: OK")
    return 0


RELEASE_SCRIPTS = ("build_unsigned.sh", "build_reproducible.sh", "make-linux.sh")


def release_script_problems() -> List[Tuple[str, str]]:
    """Each release script writes the list for what its own cargo build line builds."""
    problems = []
    for name in RELEASE_SCRIPTS:
        path = HERE / name
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            problems.append((name, "the release script is missing"))
            continue
        builds = []
        selects = []
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            words = line.replace("(", " ").replace(")", " ").replace('"', " ").split()
            for i in range(len(words) - 1):
                if words[i] == "cargo" and words[i + 1] == "build":
                    builds.append(selection_in(words[i + 2 :]))
            found = re.search(r'--select "([^"]*)"', line)
            if found and "third_party_licences.py" in text:
                selects.append(selection_in(found.group(1).split()))
        if not selects:
            problems.append((name, "does not write the third party licences (no --select)"))
        elif len(builds) != 1 or any(select != builds[0] for select in selects):
            problems.append((name, f"its cargo build line selects {builds} and the licence list is written for {selects}"))
    return problems


def selection_in(words: Sequence[str]) -> List[str]:
    """The package and feature choices among the words of a cargo build line, in a fixed order."""
    chosen = []
    i = 0
    while i < len(words):
        if words[i] in SELECT_WITH_VALUE and i + 1 < len(words):
            chosen.append(f"{words[i]} {words[i + 1]}")
            i += 2
            continue
        if words[i] in SELECT_ALONE:
            chosen.append(words[i])
        i += 1
    return sorted(chosen)


# ── Command line ─────────────────────────────────────────────────────────────


class ManifestDir(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        namespace.manifest_dir = Path(value)


class Select(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        builds = getattr(namespace, "builds", None) or []
        builds.append((getattr(namespace, "manifest_dir", None), value))
        namespace.builds = builds


def builds_of(args) -> List[Build]:
    if not getattr(args, "builds", None):
        raise Stop('name what the release builds: --select "<the choices of its cargo build line>"')
    builds = []
    for folder, select in args.builds:
        folder = (folder or REPO / "node").resolve()
        if not (folder / "Cargo.toml").is_file():
            raise Stop(f"--manifest-dir: no Cargo.toml in {folder}")
        builds.append(Build(folder, select))
    return builds


def main(argv: Sequence[str]) -> int:
    if list(argv) == ["--self-test"]:
        return self_test()
    parser = argparse.ArgumentParser(description="The licences of the third party software in a Raven release.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("write", "check", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--target", default="")
        command.add_argument("--manifest-dir", action=ManifestDir, default=None)
        command.add_argument("--select", action=Select)
        if name == "write":
            command.add_argument("--out", type=Path, required=True)
            command.add_argument("--json", type=Path)
            command.add_argument("--label", default="")
        else:
            command.add_argument("--all", action="store_true")
    scanner = commands.add_parser("scan")
    scanner.add_argument("--list", type=Path, required=True)
    scanner.add_argument("--at-least", type=int, default=0)
    scanner.add_argument("programs", type=Path, nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return 0 if scan(args.list, args.programs, args.at_least) else 1
        if args.command in ("check", "verify") and args.all:
            ok = True
            for name, target, select in RELEASES:
                builds = [Build(REPO / "node", select)]
                if args.command == "check":
                    ok = report(make_listing(builds, target), name) and ok
                else:
                    ok = verify(builds, target, name) and ok
            return 0 if ok else 1
        builds = builds_of(args)
        target = args.target or host_target()
        if args.command == "verify":
            return 0 if verify(builds, target, target) else 1
        listing = make_listing(builds, target, getattr(args, "label", ""))
        if not report(listing, getattr(args, "label", "") or target):
            return 1
        if args.command == "write":
            args.out.parent.mkdir(parents=True, exist_ok=True)
            with args.out.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(listing.as_text())
            if args.json:
                args.json.parent.mkdir(parents=True, exist_ok=True)
                with args.json.open("w", encoding="utf-8", newline="\n") as handle:
                    json.dump(listing.as_data(), handle, ensure_ascii=False, separators=(",", ":"))
                    handle.write("\n")
        return 0
    except Stop as stop:
        print(f"third_party_licences: {stop}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
