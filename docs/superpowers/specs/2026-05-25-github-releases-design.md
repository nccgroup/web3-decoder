# Automated GitHub Releases — Design

**Date:** 2026-05-25
**Status:** Approved — implemented
**Repo:** `nccgroup/web3-decoder`

**Revisions during implementation:**
- Actions SHA-pinned by default (was "optional hardening").
- Maintainer guide `docs/RELEASING.md` added.
- Tags are CalVer (`YYYY.MM.DD`), not `v`-prefixed semver.
- JAR filename is constant (`web3-decoder.jar`); the version lives in the manifest
  and on a versioned release *copy*, so the local dev build path never changes
  (supports Burp auto-reload).

## Goal

When a maintainer cuts a new version, GitHub Actions builds the Burp extension
JAR and publishes it as a downloadable GitHub Release — with a permanent
"latest" download URL — without any manual build/upload steps. Add a lightweight
CI build to catch breakage before a release is tagged.

## Decisions

| Topic | Decision |
|-------|----------|
| Release trigger | Push a CalVer tag `YYYY.MM.DD` (e.g. `2026.05.25`) |
| Same-day re-release | Micro suffix, e.g. `2026.05.25.1` |
| Pre-release | Hyphenated tag, e.g. `2026.05.25-rc1` (not marked latest) |
| "Always latest" | GitHub's latest-release pointer + a stable-named asset → one permanent URL |
| Publish mechanism | `gh` CLI (no third-party actions in the publish step) |
| Release branch | `main` (workflow file must exist in the tagged commit) |
| CI build | Yes — separate workflow on push/PR running `./gradlew build` |
| Version source | The git tag, recorded in the JAR manifest (`Implementation-Version`) |
| Artifact filename | Constant `web3-decoder.jar`; CI attaches a versioned copy too |
| Action pinning | `checkout`/`setup-java` pinned to commit SHAs (default) |

## Release ritual (what the maintainer does)

```bash
git tag 2026.05.25
git push origin 2026.05.25
```

Everything else is automated. Pre-releases use a hyphenated tag, e.g.
`2026.05.25-rc1`, and do not move the "latest" pointer. Full procedure lives in
`docs/RELEASING.md`.

## Components

### 1. Constant filename + version from the tag

`web3-decoder/build.gradle`:

```groovy
// was: version '1.0.0'
version = findProperty('releaseVersion') ?: 'dev'

jar {
    archiveVersion = ''                       // -> always web3-decoder.jar
    manifest {
        attributes(
            'Main-Class': 'com.nccgroup.web3decoder.decoder.ABIInputDecoder',
            'Implementation-Version': project.version
        )
    }
    // ...existing fat-jar config unchanged...
}
```

- `archiveVersion = ''` makes every build (local and CI) emit a constant
  `web3-decoder/build/libs/web3-decoder.jar`. The dev build path never changes, so
  Burp can be pointed at it once and auto-reload across rebuilds.
- The version is carried in the manifest instead of the filename. CI passes
  `-PreleaseVersion=<tag>`; local builds record `dev`.
- A custom property name (`releaseVersion`) avoids the clash with Gradle's reserved
  `version` project property.

### 2. Release workflow — `.github/workflows/release.yml`

```yaml
name: Release

on:
  push:
    tags:
      - '20[0-9][0-9].*'   # 2026.05.25, 2026.05.25.1, 2026.05.25-rc1, ...

permissions:
  contents: write          # required for gh release create

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2

      - uses: actions/setup-java@be666c2fcd27ec809703dec50e508c2fdc7f6654 # v5.2.0
        with:
          distribution: temurin
          java-version: '21'
          cache: gradle

      - name: Build extension JAR
        run: ./gradlew jar -PreleaseVersion="$GITHUB_REF_NAME" --no-daemon

      - name: Stage a versioned copy of the JAR
        run: cp web3-decoder/build/libs/web3-decoder.jar "web3-decoder-${GITHUB_REF_NAME}.jar"

      - name: Determine release flag
        run: |
          if [[ "$GITHUB_REF_NAME" == *-* ]]; then
            echo "RELEASE_FLAG=--prerelease" >> "$GITHUB_ENV"
          else
            echo "RELEASE_FLAG=--latest" >> "$GITHUB_ENV"
          fi

      - name: Publish release
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          gh release create "$GITHUB_REF_NAME" \
            "web3-decoder-${GITHUB_REF_NAME}.jar" \
            web3-decoder/build/libs/web3-decoder.jar \
            --title "Web3 Decoder $GITHUB_REF_NAME" \
            --generate-notes \
            $RELEASE_FLAG
```

**Why this shape:**
- Providing Temurin 21 directly means the Gradle Java-21 toolchain matches the
  runtime JDK, so no foojay JDK download is needed at build time.
- `--generate-notes` auto-builds release notes from merged PRs/commits since the
  previous tag.
- `GH_TOKEN` is the built-in `GITHUB_TOKEN`; no secrets to configure.
- Actions are pinned to commit SHAs (version in trailing comment) to minimise
  supply-chain surface.

### 3. Release assets

Each release attaches **two** files (same fat JAR, ~36 MB):
- `web3-decoder.jar` — stable name that powers the permanent "latest" URL.
- `web3-decoder-<tag>.jar` — version visible on the Releases page / for archival.

### 4. Permanent "latest" download URL

```
https://github.com/nccgroup/web3-decoder/releases/latest/download/web3-decoder.jar
```

Always resolves to the newest non-prerelease build. A **Download / Install**
section in `README.md` links here, plus a "Building from source" note documenting
the constant local build path.

### 5. CI build workflow — `.github/workflows/build.yml`

```yaml
name: CI

on:
  push:
    branches: [main, java]
  pull_request:
    branches: [main]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
      - uses: actions/setup-java@be666c2fcd27ec809703dec50e508c2fdc7f6654 # v5.2.0
        with:
          distribution: temurin
          java-version: '21'
          cache: gradle
      - run: ./gradlew build --no-daemon
```

Runs compile + tests so broken code is caught before a tag is ever cut. Branch
list is adjustable.

### 6. Maintainer documentation

`docs/RELEASING.md`: the end-to-end procedure (tag → push), CalVer scheme,
prerequisites, stable vs. pre-release, asset layout, local build path, verification,
fixing a bad release, and how to maintain the pinned action SHAs.

## Prerequisites & sequencing

- The work currently on the `java` branch (web3j 5.0.2 migration, docs, response
  decoding), **plus** `release.yml`, `build.yml`, and the `build.gradle` change,
  must be merged to `main` before the first release — tag-triggered workflows run
  the workflow file as it exists in the tagged commit.
- The maintainer cutting releases needs `contents: write` on the repo (satisfied
  for a maintainer; `GITHUB_TOKEN` inherits it via the `permissions:` block).

## Verification plan

1. Local: `./gradlew jar` emits `web3-decoder/build/libs/web3-decoder.jar` (no
   version in name); `./gradlew jar -PreleaseVersion=2026.05.25` emits the same
   filename with manifest `Implementation-Version: 2026.05.25`. *(Done.)*
2. The PR that introduces `build.yml` exercises the CI build immediately.
3. After merging to `main`, push a hyphenated throwaway tag (e.g. `2026.05.25-test1`).
   Confirm: the workflow runs green; the release exists with both JAR assets;
   it is marked **pre-release** and so does **not** move the "latest" pointer.
4. Validate the permanent latest URL on the first normal (non-hyphenated) release —
   download from `…/releases/latest/download/web3-decoder.jar` and confirm it loads
   in Burp.
5. Clean up test artifacts: `gh release delete <tag> --cleanup-tag --yes`.

## Optional hardening (not in initial scope unless requested)

- Add Dependabot (`github-actions` ecosystem) to auto-PR pinned-action SHA bumps.
- Verify the published JAR's manifest `Implementation-Version` matches the tag.

## Out of scope

- BApp Store submission / packaging.
- JAR/code signing.
- Automated version bumping (the date tag is the version; notes are auto-generated).
