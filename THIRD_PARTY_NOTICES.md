# Third-party notices

Denbox does not vendor third-party source code. These runtime dependencies are
installed by the bootstrap scripts from their upstream registries under their
own licenses:

| Component | Version | License | Installed by |
|---|---|---|---|
| [mcp](https://github.com/modelcontextprotocol/python-sdk) (Python SDK) | 2.4.0 | MIT | `scripts/bootstrap.sh` |
| [mcp-types](https://github.com/modelcontextprotocol/python-sdk) | 2.4.0 | MIT | `scripts/bootstrap.sh` |
| [PyYAML](https://github.com/yaml/pyyaml) | 6.0.3 | MIT | `scripts/bootstrap.sh` |
| [uvicorn](https://github.com/encode/uvicorn) | 0.52.3 | BSD-3-Clause | `scripts/bootstrap.sh` |
| [httpx2](https://github.com/encode/httpx) | 2.18.1 | BSD-3-Clause | `scripts/bootstrap.sh` (also imported directly by `scripts/smoke-desktop-commander-gateway.py`) |
| [cryptography](https://github.com/pyca/cryptography) | 51.0.1 (Linux and non-x86_64 macOS); 48.0.1 (macOS x86_64) | Apache-2.0 OR BSD-3-Clause | transitive via `PyJWT[crypto]`, pinned by `requirements.txt` |
| [@wonderwhy-er/desktop-commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) | 0.3.7 | MIT | `scripts/bootstrap-desktop-commander.sh` (pinned by `integrations/desktop-commander/package-lock.json`) |
| [@steipete/oracle](https://github.com/steipete/oracle) | 0.18.0 | MIT | `scripts/bootstrap-oracle.sh` (optional, pinned by `integrations/oracle/package-lock.json`) |

`mcp` and `mcp-types` are MIT-licensed by "Model Context Protocol a Series of LF
Projects, LLC." PyYAML is MIT-licensed by Kirill Simonov. uvicorn and httpx2 are
BSD-3-Clause by Tom Christie. cryptography is Apache-2.0 OR BSD-3-Clause by the
Python Cryptographic Authority and individual contributors. Desktop Commander
is MIT-licensed by Eduards Ruzga. Oracle is MIT-licensed.

## Python dependency boundary

`requirements.in` lists the direct Python pins; `requirements.txt` is the
hash-locked universal resolution generated from it with `uv pip compile` (see the
header in that file). It pins every transitive Python dependency with SHA-256
hashes and selects cryptography 51.0.1 on the Linux target and other platforms
with wheels, with a documented 48.0.1 fallback only for macOS x86_64 where newer
cryptography releases have no binary wheel. `pyproject.toml` carries the same
direct requirements and platform markers. `scripts/bootstrap.sh` installs from
the hash-locked file without upgrading pip.

The resolved Python dependency set (29-30 distributions depending on platform)
uses MIT, BSD-3-Clause, Apache-2.0, MIT-0 and PSF-2.0 licenses, and installed
package metadata contained no additional NOTICE files beyond each package's
license metadata/files at review time. This source distribution contains no
wheels, `node_modules`, native libraries or release bundles. Before
redistributing a built runtime, review the exact resolved versions and platform
packages, include their notices and satisfy all corresponding-source and
relinking obligations. The project MIT license does not replace those licenses.

## Dependency advisory status (2026-12-21 snapshot)

Advisory databases are live and change after this date.

- **Python (`pip-audit`, fresh resolution):** `mcp==2.4.0` and `mcp-types==2.4.0`
  had no known vulnerabilities in this audit; `mcp==2.0.0` had five advisories
  fixed in 2.2.0/2.4.0 and was updated. `PyYAML==6.0.3`, `uvicorn==0.52.3` and
  `httpx2==2.18.1` were clean. `cryptography==51.0.1` (the Linux target pin) was
  clean. The macOS x86_64 compatibility pin `cryptography==48.0.1` retains
  advisories CVE-2026-69248, CVE-2026-69247 and CVE-2026-69249 fixed in
  49.0.0/50.0.0+; the repository does not call the affected APIs directly, and
  macOS x86_64 is a developer quickstart path, not the Linux host target.
- **Desktop Commander (`npm audit --omit=dev --package-lock-only`):** the locked
  0.2.47 tree reported 59 vulnerabilities (2 critical, 45 high, 12 moderate) and
  was updated to 0.3.7. The fresh 0.3.7 lockfile (665 packages, all resolved on
  `registry.npmjs.org` with `sha512-` integrity and no dev dependencies) reports
  10 vulnerabilities (0 critical, 4 high, 6 moderate). The 4 high findings are
  `exceljs`/`unzipper` (Zip Slip write path not exposed by the adapter's
  `read_file`-only surface), `zod` (oversized constrained-collection memory
  exhaustion; the Denbox owner bounds rich-read arguments) and the direct
  `@wonderwhy-er/desktop-commander` package that depends on them. The 6 moderate
  findings are `archiver`, `archiver-utils`, `glob`, `rimraf`, `uuid` and
  `zip-stream`. The adapter remains optional, local-only, outside the critical
  path, proxy-constrained for proxy-aware HTTP(S) and not an OS-level network
  sandbox. See `docs/DESKTOP_COMMANDER_LOCAL.md` for the source-review notes and
  behavioral smoke evidence.
- **Oracle (`npm audit --omit=dev --package-lock-only`):** the new 0.18.0
  lockfile (317 packages) reported 0 vulnerabilities on this date. Oracle is
  optional and requires Node >=24.

`@img/sharp-libvips-*` entries in the Desktop Commander lockfile are under
LGPL-3.0-or-later (or Apache-2.0 AND LGPL-3.0-or-later for platform composites),
and `node_modules/buffers` has no license field in its package metadata. The
Desktop Commander license distribution at review was 559 MIT, 33 ISC, 22
Apache-2.0, 10 LGPL-3.0-or-later, 8 0BSD, 7 BlueOak-1.0.0, 7 BSD-3-Clause, 4
BSD-2-Clause, 3 Apache-2.0 AND LGPL-3.0-or-later, 2 (MIT AND Zlib) and smaller
counts of other terms. Name the exact platform packages and include their
notices if a built runtime is distributed.
