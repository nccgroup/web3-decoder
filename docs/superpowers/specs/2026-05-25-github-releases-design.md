# Automated GitHub Releases — Design

**Date:** 2026-05-25
**Status:** Approved (pending spec review)
**Repo:** `nccgroup/web3-decoder`

## Goal

When a maintainer cuts a new version, GitHub Actions builds the Burp extension
JAR and publishes it as a downloadable GitHub Release — with a permanent
"latest" download URL — without any manual build/upload steps. Add a lightweight
CI build to catch breakage before a release is tagged.

## Decisions

| Topic | Decision |
|-------|----------|
| Release trigger | Push a version tag `v*` (e.g. `v1.2.0`) |
| "Always latest" | GitHub's automatic latest-release pointer + a stable-named asset → one permanent URL |
| Publish mechanism | `gh` CLI (no third-party actions in the publish step) |
| Release branch | `main` (workflow file must exist in the tagged commit) |
| CI build | Yes — separate workflow on push/PR running `./gradlew build` |
| Version source | The git tag, injected into Gradle (single source of truth) |

## Release ritual (what the maintainer does)

```bash
git tag v1.2.0
git push origin v1.2.0
```

That's it. Everything else is automated. Pre-releases use a hyphenated tag, e.g.
`v1.2.0-rc1`, and are published as pre-releases (they do not move the "latest"
pointer).

## Components

### 1. Version flows from the tag

`web3-decoder/build.gradle` currently hardcodes the version. Change:

```groovy
// was: version '1.0.0'
version = findProperty('releaseVersion') ?: '1.0.0-dev'
```

- The release workflow strips the leading `v` (`v1.2.0` → `1.2.0`) and passes
  `-PreleaseVersion=1.2.0`, so the released JAR carries the tag's version.
- Local/dev builds (no property) produce `…-1.0.0-dev.jar`, making hand-built
  JARs distinguishable from released ones.
- A custom property name (`releaseVersion`) is used deliberately to avoid the
  clash with Gradle's reserved `version` project property.

### 2. Release workflow — `.github/workflows/release.yml`

```yaml
name: Release

on:
  push:
    tags: ['v*']

permissions:
  contents: write          # required for gh release create

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'
          cache: gradle

      - name: Derive version from tag
        run: echo "VERSION=${GITHUB_REF_NAME#v}" >> "$GITHUB_ENV"

      - name: Build extension JAR
        run: ./gradlew jar -PreleaseVersion="$VERSION" --no-daemon

      - name: Stage stable-named asset
        run: cp "web3-decoder/build/libs/web3-decoder-${VERSION}.jar" web3-decoder.jar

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
            "web3-decoder/build/libs/web3-decoder-${VERSION}.jar" \
            web3-decoder.jar \
            --title "Web3 Decoder $VERSION" \
            --generate-notes \
            $RELEASE_FLAG
```

**Why this shape:**
- Providing Temurin 21 directly means the Gradle Java-21 toolchain matches the
  runtime JDK, so no foojay JDK download is needed at build time.
- `--generate-notes` auto-builds release notes from merged PRs/commits since the
  previous tag.
- `GH_TOKEN` is the built-in `GITHUB_TOKEN`; no secrets to configure.

### 3. Release assets

Each release attaches **two** files:
- `web3-decoder-<version>.jar` — version is visible on the Releases page / for archival.
- `web3-decoder.jar` — stable name that powers the permanent "latest" URL.

Both are the same fat JAR (~36 MB) produced by the existing `jar` task.

### 4. Permanent "latest" download URL

```
https://github.com/nccgroup/web3-decoder/releases/latest/download/web3-decoder.jar
```

Always resolves to the newest non-prerelease build. A **Download / Install**
section is added to `README.md` linking here, with a one-line "load this JAR in
Burp → Extensions → Add" instruction.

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
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'
          cache: gradle
      - run: ./gradlew build --no-daemon
```

Runs compile + tests so broken code is caught before a tag is ever cut. Branch
list is adjustable.

## Prerequisites & sequencing

- The work currently on the `java` branch (web3j 5.0.2 migration, docs, response
  decoding), **plus** `release.yml`, `build.yml`, and the `build.gradle` version
  change, must be merged to `main` before the first release — tag-triggered
  workflows run the workflow file as it exists in the tagged commit.
- The maintainer cutting releases needs `contents: write` on the repo (satisfied
  for a maintainer; `GITHUB_TOKEN` inherits it via the `permissions:` block).

## Verification plan

1. The PR that introduces `build.yml` exercises the CI build immediately.
2. After merging to `main`, cut a hyphenated throwaway tag (e.g. `v0.0.0-test1`)
   and push it. Confirm: the workflow runs green; the release exists with both
   JAR assets; because the tag is hyphenated it is marked **pre-release** and so
   does **not** move the "latest" pointer.
3. Validate the permanent latest URL on the first real (non-hyphenated) release,
   e.g. `v1.1.0` — download from
   `…/releases/latest/download/web3-decoder.jar` and confirm it loads in Burp.
4. Clean up any test artifacts: `gh release delete <tag> --cleanup-tag`.

## Optional hardening (not in initial scope unless requested)

- SHA-pin `actions/checkout` and `actions/setup-java` instead of `@v4`.
- Verify the published JAR's manifest `Implementation-Version` matches the tag.

## Out of scope

- BApp Store submission / packaging.
- JAR/code signing.
- Automated version bumping or changelog file maintenance (release notes are
  auto-generated by GitHub instead).
