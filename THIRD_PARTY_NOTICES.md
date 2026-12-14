# Third-party notices

This repository is licensed under Apache-2.0 (see [`LICENSE`](LICENSE)). It includes the attributed MIT detector data described below; other application code is original. Provider logo assets retain their own
terms, recorded below. This file also records the runtime dependencies the Python
platform requires and their licences.

## Detection engine

The detection engine is the project's own code, written from public encoding
specifications and provider API documentation (each detector records its source
in `source_url`). The pinned Gitleaks 8.30.1 default catalog and its allowlists are bundled as
`cremore/engine/detection/gitleaks_rules.toml` under MIT, copyright (c) 2019
Zachary Rice. The complete permission/warranty notice is adjacent in
`gitleaks_LICENSE.txt` and travels with source and wheel distributions.
Source: https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml
License: https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE

CreMore adapts this data to its own regex, masking, fingerprint and candidate
pipeline; it does not invoke or bundle the Gitleaks CLI. Capture selection is
adapted for alternatives; JWT-base64 and Teams webhook matches fingerprint the
whole credential-shaped value instead of an incidental nested capture. The
PKCS#12 path rule reports an unverified file candidate. The adapter and filtering
code are original. No TruffleHog source or AGPL dependencies were copied.
The original snapshot is unchanged; the adapter records the upstream rule ID.
This catalog does not establish issuer validity or guarantee detection of all
secrets. Gitleaks CLI, when installed locally, is a development comparator only.

## Python runtime and build dependencies

These exact distributions are pinned in `requirements.txt` and `requirements-build.txt`.
They are used without source changes. Installed distributions retain their own licence
and copyright files. The source links below provide the release metadata and source archives.

| Dependency | Version | Licence | Source |
| --- | --- | --- | --- |
| annotated-doc | 0.0.5 | MIT | [release](https://pypi.org/project/annotated-doc/0.0.5/#files) |
| annotated-types | 0.8.0 | MIT | [release](https://pypi.org/project/annotated-types/0.8.0/#files) |
| anyio | 4.15.1 | MIT | [release](https://pypi.org/project/anyio/4.15.1/#files) |
| bcrypt | 5.0.0 | Apache-2.0 | [release](https://pypi.org/project/bcrypt/5.0.0/#files) |
| boto3 | 1.43.93 | Apache-2.0 | [release](https://pypi.org/project/boto3/1.43.93/#files) |
| botocore | 1.43.93 | Apache-2.0 | [release](https://pypi.org/project/botocore/1.43.93/#files) |
| certifi | 2026.10.19 | MPL-2.0 | [release](https://pypi.org/project/certifi/2026.10.19/#files) |
| cffi | 2.1.1 | MIT-0 | [release](https://pypi.org/project/cffi/2.1.1/#files) |
| click | 8.5.0 | BSD-3-Clause | [release](https://pypi.org/project/click/8.5.0/#files) |
| cryptography | 50.0.1 | Apache-2.0 OR BSD-3-Clause | [release](https://pypi.org/project/cryptography/50.0.1/#files) |
| defusedxml | 0.7.1 | PSF-2.0 | [release](https://pypi.org/project/defusedxml/0.7.1/#files) |
| dnspython | 2.9.2 | ISC | [release](https://pypi.org/project/dnspython/2.9.2/#files) |
| fastapi | 0.163.2 | MIT | [release](https://pypi.org/project/fastapi/0.163.2/#files) |
| google-re2 | 1.1.20251105 | BSD-3-Clause | [release](https://pypi.org/project/google-re2/1.1.20251105/#files) |
| greenlet | 3.5.5 | MIT AND PSF-2.0 | [release](https://pypi.org/project/greenlet/3.5.5/#files) |
| h11 | 0.16.0 | MIT | [release](https://pypi.org/project/h11/0.16.0/#files) |
| httpcore | 1.0.9 | BSD-3-Clause | [release](https://pypi.org/project/httpcore/1.0.9/#files) |
| httpx | 0.28.1 | BSD-3-Clause | [release](https://pypi.org/project/httpx/0.28.1/#files) |
| idna | 3.19 | BSD-3-Clause | [release](https://pypi.org/project/idna/3.19/#files) |
| jmespath | 1.1.0 | MIT | [release](https://pypi.org/project/jmespath/1.1.0/#files) |
| olefile | 0.47 | BSD-2-Clause AND LicenseRef-olefile-PIL | [release](https://pypi.org/project/olefile/0.47/#files) |
| opentelemetry-api | 1.45.2 | Apache-2.0 | [release](https://pypi.org/project/opentelemetry-api/1.45.2/#files) |
| psycopg | 3.3.5 | LGPL-3.0-only | [release](https://pypi.org/project/psycopg/3.3.5/#files) |
| psycopg-binary | 3.3.5 | LGPL-3.0-only | [release](https://pypi.org/project/psycopg-binary/3.3.5/#files) |
| pycparser | 3.0 | BSD-3-Clause | [release](https://pypi.org/project/pycparser/3.0/#files) |
| pydantic | 2.13.5 | MIT | [release](https://pypi.org/project/pydantic/2.13.5/#files) |
| pydantic-core | 2.46.5 | MIT | [release](https://pypi.org/project/pydantic-core/2.46.5/#files) |
| pydantic-settings | 2.15.0 | MIT | [release](https://pypi.org/project/pydantic-settings/2.15.0/#files) |
| pyjwt | 2.15.0 | MIT | [release](https://pypi.org/project/pyjwt/2.15.0/#files) |
| pymongo | 4.20.3 | Apache-2.0 | [release](https://pypi.org/project/pymongo/4.20.3/#files) |
| pymysql | 1.2.4 | MIT | [release](https://pypi.org/project/pymysql/1.2.4/#files) |
| pypdf | 7.0.1 | BSD-3-Clause | [release](https://pypi.org/project/pypdf/7.0.1/#files) |
| python-dateutil | 2.9.0.post0 | (Apache-2.0 OR BSD-3-Clause) AND BSD-3-Clause | [release](https://pypi.org/project/python-dateutil/2.9.0.post0/#files) |
| python-dotenv | 1.2.3 | BSD-3-Clause | [release](https://pypi.org/project/python-dotenv/1.2.3/#files) |
| python-tds | 1.17.1 | MIT | [release](https://pypi.org/project/python-tds/1.17.1/#files) |
| s3transfer | 0.19.2 | Apache-2.0 | [release](https://pypi.org/project/s3transfer/0.19.2/#files) |
| six | 1.17.0 | MIT | [release](https://pypi.org/project/six/1.17.0/#files) |
| slack-bolt | 1.30.0 | MIT | [release](https://pypi.org/project/slack-bolt/1.30.0/#files) |
| slack-sdk | 3.45.0 | MIT | [release](https://pypi.org/project/slack-sdk/3.45.0/#files) |
| sqlalchemy | 2.0.52 | MIT | [release](https://pypi.org/project/sqlalchemy/2.0.52/#files) |
| starlette | 1.6.0 | BSD-3-Clause | [release](https://pypi.org/project/starlette/1.6.0/#files) |
| striprtf | 0.0.33 | BSD-3-Clause | [release](https://pypi.org/project/striprtf/0.0.33/#files) |
| typing-extensions | 4.16.0 | PSF-2.0 | [release](https://pypi.org/project/typing-extensions/4.16.0/#files) |
| typing-inspection | 0.4.4 | MIT | [release](https://pypi.org/project/typing-inspection/0.4.4/#files) |
| tzdata | 2026.4 | Apache-2.0 | [release](https://pypi.org/project/tzdata/2026.4/#files) |
| urllib3 | 2.8.0 | MIT | [release](https://pypi.org/project/urllib3/2.8.0/#files) |
| uvicorn | 0.52.4 | BSD-3-Clause | [release](https://pypi.org/project/uvicorn/0.52.4/#files) |
| hatchling | 1.32.0 | MIT | [release](https://pypi.org/project/hatchling/1.32.0/#files) |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause | [release](https://pypi.org/project/packaging/26.3/#files) |
| pathspec | 1.1.1 | MPL-2.0 | [release](https://pypi.org/project/pathspec/1.1.1/#files) |
| pluggy | 1.6.0 | MIT | [release](https://pypi.org/project/pluggy/1.6.0/#files) |
| tomlkit | 0.15.1 | MIT | [release](https://pypi.org/project/tomlkit/0.15.1/#files) |
| trove-classifiers | 2026.6.1.19 | Apache-2.0 | [release](https://pypi.org/project/trove-classifiers/2026.6.1.19/#files) |

`psycopg` and `psycopg-binary` are unmodified LGPL-3.0-only libraries; their source
is available from the release links above and [psycopg](https://github.com/psycopg/psycopg).
`certifi` and the build tool `pathspec` are unmodified MPL-2.0 modules; their source
archives are also available at the exact release links above. Their code is not copied
or modified in CreMore.

`python-dateutil` is used under BSD-3-Clause, which its complete LICENSE applies to
all code. Contributions after 2017-12-01 and explicitly relicensed contributions also
offer Apache-2.0; earlier contributions that were not relicensed remain BSD-3-Clause only.
The combined expression above preserves both parts. See the [exact source LICENSE
in the release archive](https://files.pythonhosted.org/packages/66/c0/0c8b6ad9f17a802ee498c46e004a0eb49bc148f2fd230864601a86dcf6db/python-dateutil-2.9.0.post0.tar.gz).

`tzdata` package code is Apache-2.0 (Copyright (c) 2020, Paul Ganssle (Google);
Copyright (c) 2026, Stan Ulbrych). Its included IANA 2026d timezone data is public domain;
this is a separate component, not an alternative licence for the package code.
The [IANA 2026d source archive](https://data.iana.org/time-zones/releases/tzdata2026d.tar.gz)
records its per-file conditions. `google-re2` uses the BSD-3-Clause text in its exact
[source archive](https://files.pythonhosted.org/packages/6b/60/805c654ba53d685513df955ee745f71920fe8e6a284faf0f9b9dc19b659c/google_re2-1.1.20251105.tar.gz).

The `dev` extra in `pyproject.toml` declares `ruff>=0.7` (MIT).

## npm dependencies

This table lists the packages in `web/package-lock.json`, including development,
optional and platform-specific dependencies. The installed set varies by platform and build stage.
Original package copyright and licence files are retained when distributions are installed.

| Dependency | Version | Licence | Source |
| --- | --- | --- | --- |
| @emnapi/runtime | 1.11.3 | MIT | [release](https://registry.npmjs.org/@emnapi/runtime/1.11.3) |
| @img/colour | 1.1.0 | MIT | [release](https://registry.npmjs.org/@img/colour/1.1.0) |
| @img/sharp-darwin-arm64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-darwin-arm64/0.35.5) |
| @img/sharp-darwin-x64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-darwin-x64/0.35.5) |
| @img/sharp-freebsd-wasm32 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-freebsd-wasm32/0.35.5) |
| @img/sharp-libvips-darwin-arm64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-darwin-arm64/1.3.4) |
| @img/sharp-libvips-darwin-x64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-darwin-x64/1.3.4) |
| @img/sharp-libvips-linux-arm | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-arm/1.3.4) |
| @img/sharp-libvips-linux-arm64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-arm64/1.3.4) |
| @img/sharp-libvips-linux-ppc64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-ppc64/1.3.4) |
| @img/sharp-libvips-linux-riscv64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-riscv64/1.3.4) |
| @img/sharp-libvips-linux-s390x | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-s390x/1.3.4) |
| @img/sharp-libvips-linux-x64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linux-x64/1.3.4) |
| @img/sharp-libvips-linuxmusl-arm64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linuxmusl-arm64/1.3.4) |
| @img/sharp-libvips-linuxmusl-x64 | 1.3.4 | LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-libvips-linuxmusl-x64/1.3.4) |
| @img/sharp-linux-arm | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-arm/0.35.5) |
| @img/sharp-linux-arm64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-arm64/0.35.5) |
| @img/sharp-linux-ppc64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-ppc64/0.35.5) |
| @img/sharp-linux-riscv64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-riscv64/0.35.5) |
| @img/sharp-linux-s390x | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-s390x/0.35.5) |
| @img/sharp-linux-x64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linux-x64/0.35.5) |
| @img/sharp-linuxmusl-arm64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linuxmusl-arm64/0.35.5) |
| @img/sharp-linuxmusl-x64 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-linuxmusl-x64/0.35.5) |
| @img/sharp-wasm32 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later AND MIT | [release](https://registry.npmjs.org/@img/sharp-wasm32/0.35.5) |
| @img/sharp-webcontainers-wasm32 | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/@img/sharp-webcontainers-wasm32/0.35.5) |
| @img/sharp-win32-arm64 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-win32-arm64/0.35.5) |
| @img/sharp-win32-ia32 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-win32-ia32/0.35.5) |
| @img/sharp-win32-x64 | 0.35.5 | Apache-2.0 AND LGPL-3.0-or-later | [release](https://registry.npmjs.org/@img/sharp-win32-x64/0.35.5) |
| @next/env | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/env/16.4.6) |
| @next/swc-darwin-arm64 | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-darwin-arm64/16.4.6) |
| @next/swc-darwin-x64 | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-darwin-x64/16.4.6) |
| @next/swc-linux-arm64-gnu | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-linux-arm64-gnu/16.4.6) |
| @next/swc-linux-arm64-musl | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-linux-arm64-musl/16.4.6) |
| @next/swc-linux-x64-gnu | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-linux-x64-gnu/16.4.6) |
| @next/swc-linux-x64-musl | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-linux-x64-musl/16.4.6) |
| @next/swc-win32-arm64-msvc | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-win32-arm64-msvc/16.4.6) |
| @next/swc-win32-x64-msvc | 16.4.6 | MIT | [release](https://registry.npmjs.org/@next/swc-win32-x64-msvc/16.4.6) |
| @swc/helpers | 0.5.23 | Apache-2.0 | [release](https://registry.npmjs.org/@swc/helpers/0.5.23) |
| @types/node | 22.13.10 | MIT | [release](https://registry.npmjs.org/@types/node/22.13.10) |
| @types/react | 19.0.10 | MIT | [release](https://registry.npmjs.org/@types/react/19.0.10) |
| @types/react-dom | 19.0.4 | MIT | [release](https://registry.npmjs.org/@types/react-dom/19.0.4) |
| baseline-browser-mapping | 2.11.20 | Apache-2.0 | [release](https://registry.npmjs.org/baseline-browser-mapping/2.11.20) |
| caniuse-lite | 1.0.30001810 | CC-BY-4.0 | [release](https://registry.npmjs.org/caniuse-lite/1.0.30001810) |
| client-only | 0.0.1 | MIT | [release](https://registry.npmjs.org/client-only/0.0.1) |
| csstype | 3.2.3 | MIT | [release](https://registry.npmjs.org/csstype/3.2.3) |
| detect-libc | 2.1.2 | Apache-2.0 | [release](https://registry.npmjs.org/detect-libc/2.1.2) |
| nanoid | 3.3.18 | MIT | [release](https://registry.npmjs.org/nanoid/3.3.18) |
| next | 16.4.6 | MIT | [release](https://registry.npmjs.org/next/16.4.6) |
| picocolors | 1.1.1 | ISC | [release](https://registry.npmjs.org/picocolors/1.1.1) |
| postcss | 8.5.23 | MIT | [release](https://registry.npmjs.org/postcss/8.5.23) |
| react | 19.0.0 | MIT | [release](https://registry.npmjs.org/react/19.0.0) |
| react-dom | 19.0.0 | MIT | [release](https://registry.npmjs.org/react-dom/19.0.0) |
| scheduler | 0.25.0 | MIT | [release](https://registry.npmjs.org/scheduler/0.25.0) |
| semver | 7.8.5 | ISC | [release](https://registry.npmjs.org/semver/7.8.5) |
| sharp | 0.35.5 | Apache-2.0 | [release](https://registry.npmjs.org/sharp/0.35.5) |
| source-map-js | 1.2.2 | BSD-3-Clause | [release](https://registry.npmjs.org/source-map-js/1.2.2) |
| styled-jsx | 5.1.6 | MIT | [release](https://registry.npmjs.org/styled-jsx/5.1.6) |
| tslib | 2.8.1 | 0BSD | [release](https://registry.npmjs.org/tslib/2.8.1) |
| typescript | 5.8.2 | Apache-2.0 | [release](https://registry.npmjs.org/typescript/5.8.2) |
| undici-types | 6.20.0 | MIT | [release](https://registry.npmjs.org/undici-types/6.20.0) |

Next.js includes `sharp` and optional `@img` packages for image optimization.
The console uses ordinary image elements, disables optimization, and excludes
`sharp`/`@img` from standalone output in `web/next.config.ts`. The existing CI check
fails if sharp/libvips appears in that output. This inventory does not replace an image check.
LGPL components are used unmodified; source is provided by
[sharp-libvips](https://github.com/lovell/sharp-libvips) and
[libvips](https://github.com/libvips/libvips), with the exact package release archives linked above.

## Preserved licence texts

The following preserve the complete release texts, with LF line endings, trailing
spaces/tabs removed, and one final newline.

- cffi 2.1.1: [MIT No Attribution (MIT-0)](docs/licenses/cffi-2.1.1-LICENSE.txt).
  Its original text contains no copyright-holder line and retains its scope exceptions
  for directories or files carrying separate terms. It is not ordinary MIT.
- tslib 2.8.1: [Zero-Clause BSD (0BSD)](docs/licenses/tslib-2.8.1-LICENSE.txt),
  Copyright (c) Microsoft Corporation. The original permission and disclaimer are preserved.
- olefile 0.47: [complete LICENSE](docs/licenses/olefile-0.47-LICENSE.txt),
  Copyright (c) 2005-2023, Philippe Lagadec. The complete text also includes original
  PIL code terms, Copyright (c) 1997-2009 by Secret Labs AB and 1995-2009 by Fredrik Lundh,
  including retention of notices in copies/supporting documentation and limits on using
  those names for advertising or publicity. `LicenseRef-olefile-PIL` in the inventory
  refers to these preserved terms, not an inferred SPDX HPND designation.
- caniuse-lite 1.0.30001810: [CC BY 4.0 complete text](docs/licenses/caniuse-lite-1.0.30001810-LICENSE.txt).
  Package author: Ben Briggs; [project](https://github.com/browserslist/caniuse-lite),
  [exact release metadata](https://registry.npmjs.org/caniuse-lite/1.0.30001810).
  CreMore makes no source edits to the package data. Bundling or transformation by the
  web build is separate from the upstream data; preserve this attribution, the licence
  link and disclaimer, and identify changes if the data is modified. This notice does
  not assert that the data is absent from all build output.

## Rust detection module dependencies

`cremore_scan` (`rust/cremore-scan`) ships as a Python extension wheel in the
api, worker and collector images. It reads downloaded git packs, performs detection
when selected, and decodes supported release artifacts. It invokes the Subversion
client as a separate program. `rust/Cargo.lock` pins the complete workspace inventory
below, including build, test and target-specific crates; not every crate is linked
into every target. The wheel carries a CycloneDX dependency list in its dist-info SBOMs.
`cargo deny check licenses` checks the allowed licences and existing crate exceptions.

The glibc wheel also contains the Rust standard library
([MIT OR Apache-2.0](https://github.com/rust-lang/rust/blob/master/COPYRIGHT)) and
linker start/end objects (`crti`, `crtbeginS`, `crtendS`, `crtn`). The libgcc part uses
GPL-3.0-or-later WITH [GCC-exception-3.1](https://www.gnu.org/licenses/gcc-exception-3.1.html),
and the glibc part uses LGPL-2.1-or-later with its linking exception. The wheel loads
the image's glibc and libgcc_s dynamically, like other compiled wheels in that image.

| Dependency | Version | Licence from Cargo metadata | Source |
| --- | --- | --- | --- |
| aho-corasick | 1.1.5 | Unlicense OR MIT | [release](https://crates.io/crates/aho-corasick/1.1.5) |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | [release](https://crates.io/crates/autocfg/1.5.1) |
| bitflags | 1.3.2 | MIT/Apache-2.0 | [release](https://crates.io/crates/bitflags/1.3.2) |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | [release](https://crates.io/crates/bitflags/2.13.2) |
| block-buffer | 0.12.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/block-buffer/0.12.1) |
| bstr | 1.13.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/bstr/1.13.1) |
| byteorder | 1.5.0 | Unlicense OR MIT | [release](https://crates.io/crates/byteorder/1.5.0) |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | [release](https://crates.io/crates/cfg-if/1.0.5) |
| cmov | 0.5.4 | Apache-2.0 OR MIT | [release](https://crates.io/crates/cmov/0.5.4) |
| const-oid | 0.10.3 | Apache-2.0 OR MIT | [release](https://crates.io/crates/const-oid/0.10.3) |
| cpufeatures | 0.3.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/cpufeatures/0.3.1) |
| crc32fast | 1.5.5 | MIT OR Apache-2.0 | [release](https://crates.io/crates/crc32fast/1.5.5) |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 | [release](https://crates.io/crates/crypto-common/0.2.2) |
| ctutils | 0.4.8 | Apache-2.0 OR MIT | [release](https://crates.io/crates/ctutils/0.4.8) |
| defmt | 0.3.101 | MIT OR Apache-2.0 | [release](https://crates.io/crates/defmt/0.3.101) |
| defmt | 1.2.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/defmt/1.2.0) |
| defmt-macros | 1.2.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/defmt-macros/1.2.0) |
| defmt-parser | 1.1.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/defmt-parser/1.1.0) |
| digest | 0.11.3 | MIT OR Apache-2.0 | [release](https://crates.io/crates/digest/0.11.3) |
| errno | 0.3.15 | MIT OR Apache-2.0 | [release](https://crates.io/crates/errno/0.3.15) |
| faster-hex | 0.10.1 | MIT | [release](https://crates.io/crates/faster-hex/0.10.1) |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | [release](https://crates.io/crates/fastrand/2.5.0) |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | [release](https://crates.io/crates/flate2/1.1.11) |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | [release](https://crates.io/crates/getrandom/0.4.3) |
| gix-actor | 0.44.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-actor/0.44.1) |
| gix-chunk | 0.10.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-chunk/0.10.1) |
| gix-date | 0.18.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-date/0.18.1) |
| gix-error | 0.5.2 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-error/0.5.2) |
| gix-fs | 0.24.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-fs/0.24.1) |
| gix-hash | 0.28.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-hash/0.28.1) |
| gix-hashtable | 0.18.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-hashtable/0.18.1) |
| gix-object | 0.66.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-object/0.66.1) |
| gix-pack | 0.77.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-pack/0.77.0) |
| gix-parallel | 0.50.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-parallel/0.50.1) |
| gix-path | 0.14.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-path/0.14.1) |
| gix-tempfile | 26.0.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-tempfile/26.0.1) |
| gix-trace | 0.3.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-trace/0.3.1) |
| gix-utils | 0.5.2 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-utils/0.5.2) |
| gix-validate | 0.13.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-validate/0.13.1) |
| gix-zlib | 0.4.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/gix-zlib/0.4.0) |
| hash32 | 0.3.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/hash32/0.3.1) |
| hashbrown | 0.17.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/hashbrown/0.17.1) |
| heapless | 0.8.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/heapless/0.8.0) |
| heck | 0.5.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/heck/0.5.0) |
| hmac | 0.13.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/hmac/0.13.0) |
| hybrid-array | 0.4.15 | MIT OR Apache-2.0 | [release](https://crates.io/crates/hybrid-array/0.4.15) |
| itoa | 1.0.19 | MIT OR Apache-2.0 | [release](https://crates.io/crates/itoa/1.0.19) |
| jiff | 0.2.43 | Unlicense OR MIT | [release](https://crates.io/crates/jiff/0.2.43) |
| jiff-core | 0.1.5 | Unlicense OR MIT | [release](https://crates.io/crates/jiff-core/0.1.5) |
| jiff-static | 0.2.43 | Unlicense OR MIT | [release](https://crates.io/crates/jiff-static/0.2.43) |
| jiff-tzdb | 0.1.9 | Unlicense OR MIT | [release](https://crates.io/crates/jiff-tzdb/0.1.9) |
| jiff-tzdb-platform | 0.1.3 | Unlicense OR MIT | [release](https://crates.io/crates/jiff-tzdb-platform/0.1.3) |
| libc | 0.2.191 | MIT OR Apache-2.0 | [release](https://crates.io/crates/libc/0.2.191) |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [release](https://crates.io/crates/linux-raw-sys/0.12.1) |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | [release](https://crates.io/crates/lock_api/0.4.14) |
| log | 0.4.35 | MIT OR Apache-2.0 | [release](https://crates.io/crates/log/0.4.35) |
| lz4_flex | 0.14.0 | MIT | [release](https://crates.io/crates/lz4_flex/0.14.0) |
| memchr | 2.8.3 | Unlicense OR MIT | [release](https://crates.io/crates/memchr/2.8.3) |
| memmap2 | 0.9.12 | MIT OR Apache-2.0 | [release](https://crates.io/crates/memmap2/0.9.12) |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | [release](https://crates.io/crates/once_cell/1.21.4) |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | [release](https://crates.io/crates/parking_lot/0.12.5) |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | [release](https://crates.io/crates/parking_lot_core/0.9.12) |
| portable-atomic | 1.15.0 | Apache-2.0 OR MIT | [release](https://crates.io/crates/portable-atomic/1.15.0) |
| portable-atomic-util | 0.2.8 | Apache-2.0 OR MIT | [release](https://crates.io/crates/portable-atomic-util/0.2.8) |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | [release](https://crates.io/crates/proc-macro2/1.0.107) |
| prodash | 31.0.1 | MIT | [release](https://crates.io/crates/prodash/31.0.1) |
| pyo3 | 0.30.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/pyo3/0.30.1) |
| pyo3-build-config | 0.30.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/pyo3-build-config/0.30.1) |
| pyo3-ffi | 0.30.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/pyo3-ffi/0.30.1) |
| pyo3-macros | 0.30.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/pyo3-macros/0.30.1) |
| pyo3-macros-backend | 0.30.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/pyo3-macros-backend/0.30.1) |
| quick-xml | 0.42.0 | MIT | [release](https://crates.io/crates/quick-xml/0.42.0) |
| quote | 1.0.47 | MIT OR Apache-2.0 | [release](https://crates.io/crates/quote/1.0.47) |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | [release](https://crates.io/crates/r-efi/6.0.0) |
| redox_syscall | 0.5.18 | MIT | [release](https://crates.io/crates/redox_syscall/0.5.18) |
| regex | 1.13.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/regex/1.13.1) |
| regex-automata | 0.4.18 | MIT OR Apache-2.0 | [release](https://crates.io/crates/regex-automata/0.4.18) |
| regex-syntax | 0.8.11 | MIT OR Apache-2.0 | [release](https://crates.io/crates/regex-syntax/0.8.11) |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | [release](https://crates.io/crates/rustix/1.1.6) |
| ruzstd | 0.9.1 | MIT | [release](https://crates.io/crates/ruzstd/0.9.1) |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/scopeguard/1.2.0) |
| serde | 1.0.230 | MIT OR Apache-2.0 | [release](https://crates.io/crates/serde/1.0.230) |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | [release](https://crates.io/crates/serde_core/1.0.230) |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | [release](https://crates.io/crates/serde_derive/1.0.230) |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | [release](https://crates.io/crates/serde_json/1.0.157) |
| sha1dc | 0.1.5 | MIT OR Apache-2.0 | [release](https://crates.io/crates/sha1dc/0.1.5) |
| sha2 | 0.11.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/sha2/0.11.1) |
| smallvec | 1.16.5 | MIT OR Apache-2.0 | [release](https://crates.io/crates/smallvec/1.16.5) |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/stable_deref_trait/1.2.1) |
| syn | 2.0.119 | MIT OR Apache-2.0 | [release](https://crates.io/crates/syn/2.0.119) |
| syn | 3.0.10 | MIT OR Apache-2.0 | [release](https://crates.io/crates/syn/3.0.10) |
| target-lexicon | 0.13.5 | Apache-2.0 WITH LLVM-exception | [release](https://crates.io/crates/target-lexicon/0.13.5) |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | [release](https://crates.io/crates/tempfile/3.27.0) |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | [release](https://crates.io/crates/thiserror/2.0.21) |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | [release](https://crates.io/crates/thiserror-impl/2.0.21) |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | [release](https://crates.io/crates/tinyvec/1.13.3) |
| twox-hash | 2.1.5 | MIT | [release](https://crates.io/crates/twox-hash/2.1.5) |
| typenum | 1.20.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/typenum/1.20.1) |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | [release](https://crates.io/crates/unicode-ident/1.0.27) |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | [release](https://crates.io/crates/unicode-normalization/0.1.26) |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | [release](https://crates.io/crates/windows-link/0.2.1) |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | [release](https://crates.io/crates/windows-sys/0.61.2) |
| zeroize | 1.9.1 | Apache-2.0 OR MIT | [release](https://crates.io/crates/zeroize/1.9.1) |
| zlib-rs | 0.6.8 | Zlib | [release](https://crates.io/crates/zlib-rs/0.6.8) |
| zmij | 1.0.23 | MIT | [release](https://crates.io/crates/zmij/1.0.23) |

Where MIT is offered as an alternative, CreMore uses MIT. The legacy `MIT/Apache-2.0`
Cargo spelling means that alternative, as recognized by cargo-deny. Unicode data in
`unicode-ident` and `unicode-normalization` retains Unicode-3.0; `zlib-rs` retains
Zlib. These are existing crate-specific exceptions, not global permission for those licences.

## Subversion client (default Python image)

The default Python image (`api`, `worker`; not `collector`) carries the unmodified Wolfi
Subversion client so the worker can read SVN repositories. CreMore runs `/usr/bin/svn` as a
separate program from the native module; it does not link or modify it. Versions are pinned in
the `runtime-svn` stage of [`Dockerfile`](Dockerfile).

| Package | Version | Licence (Wolfi package metadata) |
| --- | --- | --- |
| [subversion](https://subversion.apache.org/), subversion-libs | 1.15.0-r1 | Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND HPND-Markus-Kuhn AND MIT AND Unicode-DFS-2015 AND FSFAP |
| [libapr](https://apr.apache.org/) | 1.7.6-r7 | Apache-2.0 |
| [apr-util](https://apr.apache.org/) | 1.6.6-r3 | Apache-2.0 AND CC0-1.0 AND OLDAP-2.7 AND Beerware |
| [serf](https://serf.apache.org/) | 1.3.10-r11 (the library file is rebuilt from the same release with GSSAPI, see below) | Apache-2.0 AND Zlib |
| [lmdb](https://www.symas.com/lmdb) | 0.9.35-r4 | OLDAP-2.8 |
| [utf8proc](https://github.com/JuliaStrings/utf8proc) | 2.12.0-r1 | MIT AND Unicode-TOU |
| [libmagic](https://www.darwinsys.com/file/) | 5.48-r4 | BSD-2-Clause |
| [cyrus-sasl](https://www.cyrusimap.org/sasl/) (cyrus-sasl-heimdal-libs) | 2.1.28-r59 | BSD-3-Clause |
| [heimdal](https://github.com/heimdal/heimdal) (heimdal-libs; heimdal — `kinit` only) | 7.8.0-r56 | BSD-3-Clause |
| [OpenSSH](https://www.openssh.com/) (openssh-client — `ssh` only; openssh-keyscan) | 10.6_p2-r0 | ISC |
| [libedit](https://thrysoee.dk/editline/) | 3.1-r21 | BSD-3-Clause |
| [PCRE2](https://github.com/PCRE2Project/pcre2) (libpcre2-8-0) | 10.49-r4 | BSD-3-Clause |
| [libselinux](https://github.com/SELinuxProject/selinux) (library only) | 3.11-r3 | libselinux-1.0 (public domain dedication) |
| [lz4](https://github.com/lz4/lz4) (liblz4-1, library only) | 1.11.1-r0 | BSD-2-Clause AND GPL-2.0-only (the shipped `liblz4.so` is the BSD-2-Clause library) |
| [libxcrypt](https://github.com/besser82/libxcrypt) (`libcrypt.so` only) | 4.5.2-r8 | GPL-2.0-or-later AND LGPL-2.1-or-later (the library is LGPL-2.1-or-later) |
| [glibc](https://www.gnu.org/software/libc/) (glibc-2.44-iconv-common: the conversion modules in `/usr/lib/gconv` only), libcrypt1-2.44 | 2.44-r28, 2.44-r7 | LGPL-2.1-or-later (unmodified library) |
| [SQLite](https://sqlite.org/) (sqlite-libs — already in the base Python image; only raised to the version Subversion was built with) | 3.54.1-r1 | blessing (public domain) |

The `iconv` and `iconvconfig` programs that come with glibc-2.44-iconv-common are removed from the
image; svn uses only the conversion modules. The Subversion server-side programs (`svnadmin`,
`svnserve`, `svnlook` and the rest) are removed too; the worker runs only `svn`. Of the heimdal programs only `kinit`
is kept (the worker gets a Kerberos ticket from an uploaded keytab). Of OpenSSH only `ssh` (the `svn+ssh://` tunnel) and
`ssh-keyscan` (reading the server key the administrator confirms) are kept; `scp`, `sftp`, `ssh-add`, `ssh-agent` and
the libselinux programs are removed. libsepol (LGPL-2.1), which apk installs as a dependency of libselinux, is not
shipped: all of its files are removed, and `ssh` and `libselinux.so.1` do not load it. `libserf-1.so.1.3.0` is rebuilt, modified only by
the upstream OpenSSL 4 backport that Wolfi also applies (`deploy/docker/serf-openssl-4.0.patch`, Apache-2.0) and our
`deploy/docker/serf-client-tls.patch` (two client TLS settings in `ssl_init_context`: TLS 1.3 post-handshake
authentication, and a trusted CA may end the chain — `X509_V_FLAG_PARTIAL_CHAIN`), from the
Apache release `serf-1.3.10.tar.bz2` (SHA-512 pinned in the `serf-build` stage) with GSSAPI enabled against the image's
Heimdal, so `svn` can use Windows integrated authentication (Negotiate) over https. Source of the LGPL libraries above: libxcrypt 4.5.2 at
<https://github.com/besser82/libxcrypt/releases/tag/v4.5.2>, glibc 2.44 at
<https://ftp.gnu.org/gnu/glibc/>, and the Wolfi build recipes of these packages (`libxcrypt.yaml`,
`glibc.yaml`) at <https://github.com/wolfi-dev/os>.

## Console font

The console bundles local Pretendard Regular, Medium and SemiBold subset WOFF2 files.
Copyright (c) 2021, Kil Hyung-jin (https://github.com/orioncactus/pretendard),
with Reserved Font Name Pretendard. The font retains the SIL Open Font License 1.1,
including its reserved-name and redistribution conditions. The complete original
notice and licence are distributed alongside the fonts in
[`Pretendard-LICENSE.txt`](web/app/%28console%29/fonts/Pretendard-LICENSE.txt).

## Provider logos in the console

The source URL, author and terms of each provider logo are recorded in
[`web/public/logos/SOURCES.md`](web/public/logos/SOURCES.md).
The Vault logo (shown for detected HashiCorp Vault tokens) is the unmodified MPL-2.0 original by HashiCorp, Inc.;
the [MPL-2.0 text](web/public/logos/LICENSE-MPL-2.0.txt) is distributed with it.
The Jenkins logo is the unmodified original by the [Jenkins project](https://jenkins.io/) under
[CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/).
The Forgejo logo is the unmodified original by the [Forgejo project](https://forgejo.org/) contributors under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
Every logo keeps the original shapes, colours and proportions; each trademark belongs to its owner.

## Host installation and test tools

| Tool | Licence | Use |
| --- | --- | --- |
| [curl](https://curl.se/) | [curl license](https://curl.se/docs/copyright.html), permissive MIT/ISC-style terms | Unmodified POSIX host command for bounded registry/health checks; also installed in the test-only runner image. No curl source is copied into CreMore. |
| [Docker Compose](https://github.com/docker/compose) | [Apache-2.0](https://github.com/docker/compose/blob/v5.0.0/LICENSE) | Official binaries used for compatibility tests, including 2.24.4, 5.0.0 and 5.7.0. Compose is not committed or shipped with CreMore. |
