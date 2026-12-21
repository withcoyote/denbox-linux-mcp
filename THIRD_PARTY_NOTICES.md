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
| [@wonderwhy-er/desktop-commander](https://github.com/wonderwhy-er/DesktopCommanderMCP) | 0.3.7 (lockfile overrides: unzipper 0.12.5, uuid 11.1.1, glob 15.0.9) | MIT | `scripts/bootstrap-desktop-commander.sh` (pinned by `integrations/desktop-commander/package-lock.json`) |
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
cryptography releases have no binary wheel. That fallback retains three
advisories fixed in 49.0.0/50.0.0+ (GHSA-g6cj-pr64-35w5 / CVE-2026-69247,
GHSA-m2h6-j472-rp4c / CVE-2026-69248 and GHSA-jwv3-5hgf-82ww / CVE-2026-69249);
newer releases publish arm64-only macOS wheels, so fixing the Intel macOS
quickstart would require dropping that path or a source build with a Rust
toolchain. `pyproject.toml` carries the same direct requirements and platform
markers. `scripts/bootstrap.sh` installs from the hash-locked file without
upgrading pip.

The resolved Python dependency set (29-30 distributions depending on platform)
uses MIT, BSD-3-Clause, Apache-2.0, MIT-0 and PSF-2.0 licenses, and installed
package metadata contained no additional NOTICE files beyond each package's
license metadata/files at review time. This source distribution contains no
wheels, `node_modules`, native libraries or release bundles. Before
redistributing a built runtime, review the exact resolved versions and platform
packages, include their notices and satisfy all corresponding-source and
relinking obligations. The project MIT license does not replace those licenses.

## Dependency advisory status (2026-12-21 recheck)

Advisory databases are live and change after this date. Every pinned Python
requirement and Desktop Commander/Oracle lockfile package was rechecked against
`pip-audit`, the npm advisory feed and OSV.

- **Python (`pip-audit` fresh resolution and OSV batch check):** `mcp==2.4.0`,
  `mcp-types==2.4.0`, `PyYAML==6.0.3`, `uvicorn==0.52.3`, `httpx2==2.18.1` and
  `cryptography==51.0.1` (the Linux target pin) had no known vulnerabilities in
  this audit; the hash-locked Linux resolution was clean. The macOS x86_64
  compatibility pin `cryptography==48.0.1` retains the three advisories above
  fixed in 49.0.0/50.0.0+; the repository does not import or call cryptography
  APIs directly (it is installed transitively via `PyJWT[crypto]`), and macOS
  x86_64 is a developer quickstart path, not the Linux host target. Because
  cryptography 49.0.0 through 51.0.1 publish arm64-only macOS wheels and the
  bootstrap requires binary cryptography wheels, no safe compatible fix exists
  for Intel macOS short of dropping that quickstart path or requiring a
  Rust/OpenSSL source build; the residual is disclosed rather than hidden.
- **Desktop Commander (`npm audit --omit=dev --package-lock-only`):** the locked
  0.2.47 tree historically reported 59 vulnerabilities and was updated to 0.3.7.
  The fresh 0.3.7 lockfile reported 10 vulnerabilities (0 critical, 4 high, 6
  moderate) from `exceljs`, `unzipper`, `zod`, the direct package, `archiver`,
  `archiver-utils`, `glob`, `rimraf`, `uuid` and `zip-stream`. Reviewed
  `overrides` now pin `unzipper==0.12.5` (fixes GHSA-2756-j7rr-9464 and removes
  the `fstream`/`rimraf` chain), `uuid==11.1.1` (fixes GHSA-w5hq-g745-h8pq) and
  nested `glob==15.0.9` under `archiver-utils` 2.1.0 and `zip-stream` 4.1.1's
  `archiver-utils` 3.0.4 (fixes GHSA-c6wh-w8c3-cv3g and clears the `archiver`,
  `archiver-utils` and `zip-stream` propagation). The direct `glob` dependency
  is 14.0.9, above that advisory's `<=14.0.5` range. The remediated lockfile
  (570 packages including root, all resolved on `registry.npmjs.org` with
  `sha512-` integrity and no dev dependencies) reports **2 high vulnerabilities
  (0 critical, 0 moderate)**: `zod==3.25.76` GHSA-mrhx-c7xc-m3w5 (memory
  exhaustion while validating oversized constrained collections, fixed only in
  `zod>=4.6.6`) and the direct `@wonderwhy-er/desktop-commander` package
  propagated through `zod`. There is no fixed zod 3.x release, and forcing
  zod 4.6.7 breaks Desktop Commander 0.3.7's MCP tool schemas because its
  `zod-to-json-schema` conversion emits empty schemas (tested and rejected).
  Desktop Commander 0.3.7 is the latest stable release, and its 0.3.8/0.3.9
  alpha releases still pin `zod ^3.24.1`. The residual is mitigated by the
  adapter's read-only `read_file` surface and the owner's validated and bounded
  rich-read arguments; the adapter remains optional, local-only, outside the
  critical path, proxy-constrained for proxy-aware HTTP(S) and not an OS-level
  network sandbox. See `docs/DESKTOP_COMMANDER_LOCAL.md` for review notes and
  behavioral smoke evidence.
- **Oracle (`npm audit --omit=dev --package-lock-only` and OSV):** the 0.18.0
  lockfile (317 packages) reported 0 vulnerabilities on this date. Oracle is
  optional and requires Node >=24.

`@img/sharp-libvips-*` entries in the Desktop Commander lockfile are under
LGPL-3.0-or-later (or Apache-2.0 AND LGPL-3.0-or-later for platform composites),
and every resolved package in that lockfile declares a license field. The
Desktop Commander license distribution at this review was 474 MIT, 22
Apache-2.0, 22 ISC, 11 BlueOak-1.0.0, 10 LGPL-3.0-or-later, 8 0BSD, 7
BSD-3-Clause, 4 BSD-2-Clause, 3 Apache-2.0 AND LGPL-3.0-or-later, 2
(MIT AND Zlib) and single packages under Apache-2.0 AND LGPL-3.0-or-later AND
MIT, Python-2.0, (MIT OR GPL-3.0-or-later), (BSD-3-Clause OR GPL-2.0),
(WTFPL OR MIT) and (MIT OR GPL-3.0). Name the exact platform packages and
include their notices if a built runtime is distributed.
