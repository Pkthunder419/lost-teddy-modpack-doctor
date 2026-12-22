# ModPack Doctor (alpha)

**A preflight checker for lawful, creator-owned mod packages.** Find conflicts before you install. No game-specific integrations or assets. Developed by Lost Teddy Productions as an independent utility. This free basic CLI and Action are MIT licensed.

## Quick start

Requires Python 3.10+; only Python standard-library dependencies. On Windows use `py -3` instead of `python3` if necessary.

```sh
python3 examples/generate.py demo-local
python3 -m modpack_doctor demo-local/pack.json --fail-on-warnings
python3 examples/generate.py demo-conflict --conflict
python3 -m modpack_doctor demo-conflict/pack.json
```

The clean synthetic pack exits 0. The conflict demo exits 2 and reports which mod contains the overlapping path. Reports are JSON. Warnings require review; use strict mode to block on warnings. No files are extracted or installed. Original plain-text fixtures are generated in a new local directory.

## Inspect your own local ZIPs

Place the manifest next to the local ZIPs (or a subfolder within that directory, without symlinks). Write a manifest such as:

```json
{
  "schema_version": 1,
  "target": {"game": "my-game", "version": "1.2.0"},
  "mods": [
    {
      "id": "my-base-mod",
      "version": "1.0.0",
      "archive": "base.zip",
      "game_version": ">=1.0.0,<2.0.0",
      "dependencies": {},
      "license": "MIT"
    },
    {
      "id": "my-addon",
      "version": "1.0.0",
      "archive": "addon.zip",
      "game_version": "1.2.0",
      "dependencies": {"my-base-mod": ">=1.0.0,<2.0.0"},
      "license": "MIT"
    }
  ]
}
```

Add each mod's `sha256` (64 hex characters) from a trusted publisher; without it the scanner computes the fingerprint but warns it was not pinned. A matching digest proves consistency with an expected digest, **not** trustworthiness or authenticity. License names are declarations; this tool cannot establish copyright ownership or redistribution rights.

Stable numeric versions are three components (e.g. `1.2.3`). Constraints are exact versions, `*`, or comma-separated comparisons using `>=`, `>`, `<=`, `<`, `==`; prerelease, caret, OR and tilde syntax are rejected in alpha. Pack IDs are case-insensitive. Paths are evaluated conservatively using Unicode NFKC and case-folding. Treat every mod ZIP as installing into the same common root; actual game/mod-loader semantics may differ. File-path overlaps are flagged rather than assuming a winner. Dependency cycles block the scan.

## GitHub Action

In an authorized test repository, check out this action alongside the caller's manifest, or reference a reviewed published release by exact commit SHA. Requires a Bash/Linux runner with Python 3.10+ and `realpath`. This repository tests the local composite action with:

```yaml
permissions:
  contents: read
jobs:
  modpack-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: '3.11'
      - run: python3 examples/generate.py demo-local
      - uses: ./
        with:
          manifest: demo-local/pack.json
          fail-on-warnings: 'true'
```

The action itself has no secrets, write permissions, network calls, or package dependencies. The included workflow pins its GitHub-maintained dependencies to full commit SHAs; keep the pins current. Review any added third-party actions before production use. It refuses an input manifest outside the checked-out repository.

## What it checks

- Game/version requirements, missing or incompatible dependencies, cycles and self dependencies.
- SHA-256 checksums, missing checksum/license declarations, malformed manifests.
- Duplicate paths and portable case/Unicode collisions, file-versus-directory conflicts, traversal, Windows reserved/device paths, special/symlink members, encrypted files, unsupported compression, duplicate central-directory header offsets, nested archives, executable/script filename or mode flags.
- Limits: up to 200 mods, 512 KiB manifest, 256 MiB compressed ZIP, 1 GiB combined compressed ZIPs, 20,000 entries, 8 MiB central directory, 1 GiB declared expanded size, 256 MiB member; expansion ratios above 200:1 for members above 1 MiB are blocked. Multi-volume/ZIP64 central directories or ambiguous prepended/trailing data are unsupported. Large aggregate findings are truncated while totals remain accurate.

**Important limitations:** This reads the ZIP central directory and archive-byte fingerprint only. It does not decompress, extract, execute, inspect file contents, verify CRC/local header integrity, resolve actual mod-loader behavior, detect malware, sign packages, or analyze arbitrary game formats. Executable/script extensions and metadata are review flags, not malware verdicts; a clean report is not a safety guarantee. Do not use it as the only protection for untrusted packages. Keep scan datasets synthetic or approved; the report includes mod IDs and relevant member paths, so avoid exposing private names in public CI logs. Use isolated inspection and an independently trusted security scanner. Archives must remain unchanged during scan; the scanner is not a sandbox against a concurrently malicious local filesystem.

No gameplay changes, cheats, DRM bypasses, memory hooks, or game assets are shipped. Only scan packages you are authorized to inspect. The original basic module is released under the [MIT license](LICENSE).
