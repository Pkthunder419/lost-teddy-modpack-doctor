"""Read-only manifest and ZIP central-directory scanner.

No installation, extraction, execution, external requests, or content scanning.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import struct
import sys
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

MAX_MANIFEST = 512 * 1024
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_PACK_ARCHIVES = 1024 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_CENTRAL = 8 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_MEMBER = 256 * 1024 * 1024
MAX_RATIO = 200
MAX_MODS = 200
MAX_FINDINGS = 2000
ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\Z")
VERSION = re.compile(r"(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\Z")
RANGE_TERM = re.compile(r"(==|>=|<=|>|<)?\s*((?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8}))\Z")
SHA = re.compile(r"[a-fA-F0-9]{64}\Z")
RISK_EXT = {".exe", ".dll", ".com", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".psm1",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".py", ".jar",
            ".so", ".dylib", ".elf", ".asi", ".app", ".desktop", ".lnk", ".reg", ".apk"}
NESTED = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab"}
RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10))}
LICENSE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+()_-]{0,179}\Z")


class InputError(ValueError):
    pass


class Report:
    def __init__(self):
        self.findings = []
        self.archives = []
        self.truncated = False
        self.counts = {"error": 0, "warning": 0}

    def add(self, severity, code, message, mod=None, member=None):
        self.counts[severity] += 1
        if len(self.findings) >= MAX_FINDINGS:
            self.truncated = True
            return
        result = {"severity": severity, "code": code, "message": message}
        if mod is not None:
            result["mod"] = mod
        if member is not None:
            result["member"] = member[:240]
        self.findings.append(result)

    def result(self, strict):
        fail = bool(self.counts["error"] or (strict and self.counts["warning"]))
        return {
            "schema_version": 1,
            "passed": not fail,
            "counts": self.counts,
            "findings_truncated": self.truncated,
            "archives": self.archives,
            "findings": self.findings,
            "limitations": "Metadata and checksum preflight only; no malware verdict or install compatibility guarantee.",
        }


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("Duplicate JSON property")
        obj[key] = value
    return obj


def version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        raise InputError("Expected stable numeric version major.minor.patch")
    return tuple(int(x) for x in value.split("."))


def satisfies(value, constraint):
    actual = version(value)
    if constraint == "*":
        return True
    if not isinstance(constraint, str) or len(constraint) > 120:
        raise InputError("Invalid version constraint")
    terms = constraint.split(",")
    if not 1 <= len(terms) <= 5:
        raise InputError("Invalid version constraint")
    results = []
    for term in terms:
        m = RANGE_TERM.fullmatch(term.strip())
        if not m:
            raise InputError("Unsupported version constraint; use stable versions and comma-separated comparisons")
        op, raw = m.groups()
        limit = version(raw)
        results.append({None: actual == limit, "==": actual == limit, ">=": actual >= limit,
                "<=": actual <= limit, ">": actual > limit, "<": actual < limit}[op])
    return all(results)


def canonical_path(raw):
    # Conservative portable Windows/POSIX target name; never use it to write a file.
    if not isinstance(raw, str) or not raw or len(raw) > 1024:
        raise InputError("Invalid member name length")
    if "\\" in raw or raw.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise InputError("Absolute, backslash, or control-character path")
    clean = raw[:-1] if raw.endswith("/") else raw
    parts = clean.split("/")
    canonical = []
    for p in parts:
        norm = unicodedata.normalize("NFKC", p)
        if (not norm or norm in {".", ".."} or norm.endswith((".", " "))
                or any(c in '<>:"\\|?*/' or unicodedata.category(c).startswith("C") for c in norm)
                or norm.split(".")[0].casefold() in RESERVED):
            raise InputError("Traversal, ambiguous or unsafe portable filename")
        canonical.append(norm.casefold())
    return "/".join(canonical)


def archive_file(root, raw):
    canonical_path(raw)
    if not raw.lower().endswith(".zip"):
        raise InputError("Archive must be a relative .zip file")
    base = root.resolve()
    file = base.joinpath(*PurePosixPath(raw).parts)
    # No following archive paths through symbolic links.
    cur = base
    for part in PurePosixPath(raw).parts:
        cur = cur / part
        if cur.is_symlink():
            raise InputError("Archive path contains symbolic link")
    if not file.is_file() or not file.resolve().is_relative_to(base):
        raise InputError("Archive does not exist within modpack root")
    return file


def load_manifest(path):
    if not path.is_file() or path.stat().st_size > MAX_MANIFEST:
        raise InputError("Manifest is missing or too large")
    with path.open("rb") as f:
        raw = f.read(MAX_MANIFEST + 1)
    if len(raw) > MAX_MANIFEST:
        raise InputError("Manifest too large")
    try:
        data = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=lambda _: (_ for _ in ()).throw(InputError("Invalid JSON number")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise InputError("Invalid manifest JSON") from e
    if not isinstance(data, dict) or set(data) != {"schema_version", "target", "mods"} or type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise InputError("Unexpected manifest fields or schema version")
    target = data["target"]
    if not isinstance(target, dict) or set(target) != {"game", "version"} or not isinstance(target["game"], str) or not ID.fullmatch(target["game"]):
        raise InputError("Invalid game target")
    version(target["version"])
    mods = data["mods"]
    if not isinstance(mods, list) or not 1 <= len(mods) <= MAX_MODS:
        raise InputError("Expected between 1 and 200 mods")
    validated = []
    ids = set()
    for m in mods:
        required = {"id", "version", "archive", "game_version", "dependencies"}
        if not isinstance(m, dict) or not required <= set(m) or not set(m) <= required | {"license", "sha256"}:
            raise InputError("Malformed mod fields")
        modid = m["id"]
        if not isinstance(modid, str) or not ID.fullmatch(modid) or modid.casefold() in ids:
            raise InputError("Invalid or duplicate mod ID")
        ids.add(modid.casefold())
        version(m["version"])
        canonical_path(m["archive"])
        satisfies(target["version"], m["game_version"])
        dependencies = m["dependencies"]
        if not isinstance(dependencies, dict) or len(dependencies) > MAX_MODS:
            raise InputError("Invalid dependencies mapping")
        depids = set()
        for depid, constraint in dependencies.items():
            if not ID.fullmatch(depid) or depid.casefold() in depids:
                raise InputError("Invalid or duplicate dependency ID")
            depids.add(depid.casefold())
            satisfies("0.0.0", constraint)
        if "license" in m and (not isinstance(m["license"], str) or not LICENSE.fullmatch(m["license"])):
            raise InputError("Invalid license metadata")
        if "sha256" in m and (not isinstance(m["sha256"], str) or not SHA.fullmatch(m["sha256"])):
            raise InputError("Invalid archive SHA-256")
        validated.append(m)
    return target, validated


def preflight_central_directory(stream, size):
    # Limit metadata allocation before ZipFile initializes. Deliberately reject
    # multi-volume, ZIP64 and prepended/trailing data (not supported in alpha).
    tail_size = min(size, 65_557)
    stream.seek(size - tail_size)
    tail = stream.read(tail_size)
    for offset in range(len(tail) - 22, -1, -1):
        if tail[offset:offset + 4] != b"PK\x05\x06":
            continue
        _, disk, central_disk, disk_entries, entries, central_size, central_offset, comment = struct.unpack_from("<4s4H2IH", tail, offset)
        if offset + 22 + comment != len(tail):
            continue
        if (disk or central_disk or disk_entries != entries or entries > MAX_ENTRIES
                or central_size > MAX_CENTRAL or central_offset + central_size != size - tail_size + offset):
            raise InputError("Unsupported or excessive central directory")
        return entries
    raise InputError("Missing ZIP end record")


def inspect_archive(file, mod, report, owners):
    id_ = mod["id"]
    if file.stat().st_size > MAX_ARCHIVE:
        report.add("error", "archive_too_large", "Archive exceeds scanner size limit.", id_)
        return
    record = {"mod": id_, "sha256": None, "entries": None, "claimed_expanded_bytes": None}
    report.archives.append(record)
    try:
        with file.open("rb") as stream:
            h = hashlib.sha256()
            read = 0
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                read += len(block)
                if read > MAX_ARCHIVE:
                    raise InputError("Archive grew beyond scanner limit")
                h.update(block)
            digest = h.hexdigest()
            record["sha256"] = digest
            if "sha256" not in mod:
                report.add("warning", "checksum_missing", "No expected SHA-256; computed fingerprint only.", id_)
            elif digest != mod["sha256"].lower():
                report.add("error", "checksum_mismatch", "Archive SHA-256 differs from manifest.", id_)
            declared_entries = preflight_central_directory(stream, read)
            stream.seek(0)
            with zipfile.ZipFile(stream, "r") as z:
                members = z.infolist()
                record["entries"] = len(members)
                if len(members) != declared_entries or len(members) > MAX_ENTRIES:
                    report.add("error", "entry_limit", "Archive exceeds entry count limit.", id_)
                    return
                if not members:
                    report.add("warning", "empty_archive", "Archive contains no members.", id_)
                elif min(i.header_offset for i in members) != 0:
                    report.add("error", "prepended_data", "Archive begins with data before the first local member.", id_)
                total = sum(i.file_size for i in members)
                record["claimed_expanded_bytes"] = total
                if total > MAX_EXPANDED:
                    report.add("error", "expanded_size_limit", "Claimed expanded archive size exceeds limit.", id_)
                local = {}
                offsets = set()
                for m in members:
                    raw = m.orig_filename
                    try:
                        key = canonical_path(raw)
                    except InputError:
                        report.add("error", "unsafe_path", "Archive member has an unsafe portable path.", id_, raw)
                        continue
                    directory = m.is_dir()
                    if key in local:
                        report.add("error", "intra_archive_collision", "Duplicate or portable-case-equivalent member.", id_, raw)
                    else:
                        local[key] = directory
                    mode = m.external_attr >> 16
                    filetype = stat.S_IFMT(mode)
                    if m.create_system == 3 and filetype not in {0, stat.S_IFREG, stat.S_IFDIR}:
                        report.add("error", "special_member", "Symbolic link or other special ZIP member.", id_, raw)
                    if m.create_system == 3 and filetype and ((filetype == stat.S_IFDIR) != directory):
                        report.add("error", "type_conflict", "Archive filename and Unix member type disagree.", id_, raw)
                    if m.flag_bits & 1:
                        report.add("error", "encrypted_member", "Encrypted member cannot be inspected as content.", id_, raw)
                    if m.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA}:
                        report.add("error", "unsupported_compression", "Unknown compression method.", id_, raw)
                    if m.file_size > MAX_MEMBER or (m.file_size > 1024 * 1024 and m.file_size > MAX_RATIO * max(1, m.compress_size)):
                        report.add("error", "expansion_risk", "Claimed member size/compression ratio exceeds limits.", id_, raw)
                    if m.header_offset in offsets:
                        report.add("error", "duplicate_offset", "Several members reference the same local-header offset.", id_, raw)
                    offsets.add(m.header_offset)
                    if m.header_offset < 0 or m.header_offset >= read:
                        report.add("error", "invalid_offset", "Member points outside archive bytes.", id_, raw)
                    if not directory:
                        ext = PurePosixPath(key).suffix
                        if ext in RISK_EXT or (m.create_system == 3 and mode & 0o111):
                            report.add("warning", "executable_risk", "Executable or script requires independent review; not a malware verdict.", id_, raw)
                        if ext in NESTED:
                            report.add("warning", "nested_archive", "Nested archive not scanned recursively.", id_, raw)
                    if not directory:
                        prior = owners.get(key)
                        if prior and prior != id_:
                            report.add("error", "cross_mod_collision", f"Same portable file path also occurs in mod {prior}.", id_, raw)
                        owners.setdefault(key, id_)
                    # Directory and file prefix conflicts handled globally after scan.
                    if directory:
                        owners.setdefault(key + "/", id_)
    except (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError, InputError, OverflowError):
        report.add("error", "invalid_archive", "Archive could not be safely read as ZIP metadata.", id_)


def scan(manifest, strict=False):
    report = Report()
    try:
        target, mods = load_manifest(manifest)
    except (InputError, OSError, TypeError):
        report.add("error", "invalid_manifest", "Manifest is invalid; check schema, version syntax, and file limits.")
        return report.result(strict)
    by_id = {m["id"].casefold(): m for m in mods}
    owners = {}
    scanned_bytes = 0
    for mod in mods:
        id_ = mod["id"]
        if not satisfies(target["version"], mod["game_version"]):
            report.add("error", "game_version_mismatch", "Game version violates mod constraint.", id_)
        if "license" not in mod:
            report.add("warning", "license_missing", "License not declared; confirm redistribution rights independently.", id_)
        for dep, constraint in mod["dependencies"].items():
            other = by_id.get(dep.casefold())
            if other is None:
                report.add("error", "missing_dependency", f"Missing dependency {dep}.", id_)
            elif other is mod:
                report.add("error", "self_dependency", "Mod depends on itself.", id_)
            elif not satisfies(other["version"], constraint):
                report.add("error", "dependency_version_mismatch", f"Dependency {dep} violates required version.", id_)
        try:
            file = archive_file(manifest.parent, mod["archive"])
        except InputError:
            report.add("error", "archive_path_invalid", "Archive path invalid or missing within manifest directory.", id_)
            continue
        try:
            file_size = file.stat().st_size
        except OSError:
            report.add("error", "archive_path_invalid", "Archive could not be read.", id_)
            continue
        scanned_bytes += file_size
        if scanned_bytes > MAX_PACK_ARCHIVES:
            report.add("error", "pack_archive_size_limit", "Combined archive sizes exceed scanner limit.", id_)
            continue
        inspect_archive(file, mod, report, owners)
    # Detect dependency cycles without relying on Python recursion.
    graph = {m["id"].casefold(): {d.casefold() for d in m["dependencies"] if d.casefold() in by_id}
             for m in mods}
    remaining = set(graph)
    while remaining:
        roots = {n for n in remaining if not (graph[n] & remaining)}
        if not roots:
            # Report residual nodes conservatively; they can include dependents of a cycle.
            report.add("error", "dependency_cycle", "Dependency graph contains a cycle or a node blocked by one.")
            break
        remaining -= roots
    for key, owner in owners.items():
        if key.endswith("/"):
            path = key[:-1]
            if path in owners:
                report.add("error", "file_directory_conflict", "A path is declared as both file and directory.", owner, path)
        else:
            parts = key.split("/")
            for i in range(1, len(parts)):
                prefix = "/".join(parts[:i])
                if prefix in owners:
                    report.add("error", "file_directory_conflict", "A file path is also a parent directory.", owner, prefix)
                    break
    return report.result(strict)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect local modpack ZIP metadata without installing or extracting.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--fail-on-warnings", action="store_true")
    args = parser.parse_args(argv)
    result = scan(args.manifest, args.fail_on_warnings)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0 if result["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
