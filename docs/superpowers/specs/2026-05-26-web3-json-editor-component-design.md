# Design: Custom highlighted JSON editor for the Web3 tabs

**Date:** 2026-05-26
**Status:** Approved
**Scope:** A reusable Swing editor component replacing Burp's `RawEditor` in the Web3
Request tab, Web3 Response tab, and the Calldata Codec panel. UI only — no change to
decoding, ABI resolution, or network behaviour.

## Problem

The **Web3 Request** and **Web3 Response** tabs (and the standalone **Web3** suite tab's
Calldata Codec) currently render decoded JSON in Burp's stock `RawEditor`
(`api.userInterface().createRawEditor()`). That gives a search bar but plain, unhighlighted
text. For decoded Web3 calldata — function signatures, typed args, addresses, multicall
trees, decode errors — flat monochrome JSON is hard to scan.

We want a component that makes these tabs look first-class: syntax-highlighted JSON,
domain-aware highlighting (function names, addresses, decode errors), a line-number
gutter, current-line/bracket emphasis, and our own search bar — while staying editable so
the Request tab's edit → re-encode round-trip keeps working, and while matching Burp's
fonts/sizes and light/dark theme.

## Goals

- Syntax-highlighted JSON (keys, strings, numbers, booleans/null, punctuation).
- **Semantic** highlighting on top of lexical: function signatures, `0x` addresses and hex
  byte strings, and decode-error fields (`status`/`reason`).
- A **live JSON-validity** indicator while editing (red underline + tooltip at the parse
  error offset).
- Our own search bar: highlight-all matches, next/prev navigation, case-sensitivity
  toggle, regex toggle.
- A line-number gutter, current-line tint, and bracket-match tint.
- Editable, exposing the surface the existing editors rely on (`isModified`, get/set text,
  selection) so the re-encode round-trip is unchanged.
- Match Burp's FlatLaf theme and editor font; re-theme when the user flips light/dark.
- Drop-in across all three call sites (the Calldata editor holds hex, not JSON, so the
  component must degrade gracefully to plain text).

## Non-goals

- Collapsible/foldable JSON nodes (explicitly deferred to keep this focused).
- Replacing `RawEditor` anywhere outside these three call sites.
- Changing any decode/encode, ABI, proxy, or network logic.
- Performance tuning for very large documents — Web3 payloads are small-to-moderate and
  `JTextPane` is adequate; folding/virtualization is out of scope.

## Approach

Hand-roll the editor on **core Swing (`JTextPane` + `StyledDocument`)** rather than adopt a
syntax-highlighting library (RSyntaxTextArea was considered — see Rejected alternatives).
Styling uses **a single text-based pass** (approach A): run Jackson's streaming
`JsonParser` over the editor text, emit a styled span per token from the token type plus a
stack of enclosing field names for semantic context. One code path serves both initial
render and live edits.

The decisive factor is **semantic** highlighting. Because we own the JSON we render and the
meaning of a value depends on its enclosing key, a context-tracking pass over our own data
gives function-name/error/address highlighting almost for free, whereas a library lexer
colors lexically (all strings alike) and would need a custom context-aware tokenizer or a
second highlight system layered on top.

Rejected alternatives:
- **RSyntaxTextArea** — mature JSON highlighting and find/replace, but does not follow
  FlatLaf (manual color wiring + re-apply on theme switch), adds ~1 MB, and its line-based,
  context-free `TokenMaker` makes semantic (key-aware) highlighting awkward.
- **Serialize-time styling from the `JsonNode` + a separate text re-styler for edits** —
  richest semantic knowledge, but two code paths that must agree; the field-context stack
  in approach A already covers our semantic cases, so the extra path is not worth the drift
  risk.
- **Regex/line-based highlighter** — simplest, but no structural awareness; nested context
  and the validity marker get fragile.

## Components

New package: `com.nccgroup.web3decoder.ui.editor`. Small, single-purpose units; the pure
logic is isolated from Swing so it carries the test weight.

### New: `ui/editor/Web3JsonEditor` (Swing — the panel)

The only class the call sites touch. A `JPanel` composing a `JTextPane` inside a
`JScrollPane`, the `LineNumberGutter` as the scroll pane's row header, and a `SearchBar`
docked above the scroll pane (hidden until toggled).

Public API (mirrors what the call sites need from `RawEditor`):

| Method | Behaviour |
|--------|-----------|
| `Component getComponent()` | the panel itself, for `uiComponent()` |
| `void setText(String)` | sets content **and** resets the modified flag (programmatic, not a user edit); triggers a re-style |
| `String getText()` | current document text |
| `void setEditable(boolean)` | read-only vs editable; gutter/search still work when read-only |
| `boolean isModified()` | true after a user edit, false after `setText(...)` |
| `String getSelectedText()` | selected text, or null/empty when no selection |
| `int selectionStart()` | caret/selection start offset, for building Burp's `Selection` |

Constructed with an editable flag and a `Logging` for error reporting. It owns a debounced
re-style (a `javax.swing.Timer`, ~200 ms) so typing stays smooth, and a `DocumentListener`
that sets `modified` on user edits only.

### New: `ui/editor/JsonStyleScanner` (pure — no Swing)

`scan(String text) → ScanResult` where `ScanResult` carries `List<StyleSpan>` and an
optional `ParseError(offset, message)`. A `StyleSpan` is `(start, end, StyleKind)`.

Runs Jackson `JsonParser` over the text, using `getTokenLocation()` / `getCurrentLocation()`
for offsets and a stack of enclosing field names for context. Style kinds and rules:

| StyleKind | Rule |
|-----------|------|
| `KEY` | field-name tokens |
| `STRING` / `NUMBER` / `BOOL_NULL` | by token type |
| `PUNCTUATION` | `{} [] , :` |
| `FUNCTION` | string value whose enclosing key is `function` |
| `ADDRESS` | value matching `^0x[0-9a-fA-F]{40}$` |
| `HEX` | value matching `^0x[0-9a-fA-F]+$` longer than an address |
| `ERROR` | value of key `status` when it is `error`/`skipped`; any `reason` value |

On a Jackson parse exception, the carried `JsonLocation` offset becomes the `ParseError`;
the scanner returns whatever spans it produced before the failure. For input that is not
JSON (the hex calldata editor), `scan` returns a single plain span covering the whole text
and no error.

### New: `ui/editor/JsonSearchEngine` (pure — no Swing)

`find(String text, String query, boolean caseSensitive, boolean regex) → List<Range>` where
`Range` is `(start, end)`. Plain mode does literal substring scanning (case folded unless
`caseSensitive`); regex mode compiles the query as a Java `Pattern` (with
`CASE_INSENSITIVE` unless `caseSensitive`). An invalid regex or empty query returns an empty
list (the caller tints the field; no crash).

### New: `ui/editor/SearchBar` (Swing)

Toggled with **Ctrl/Cmd-F**, closed with **Esc**. Layout: `[ query ] 3/7 ▲ ▼ [Aa] [.*]`.
Incremental — recomputes ranges via `JsonSearchEngine` as the query/flags change and paints
all matches through the `JTextPane` `Highlighter` (a custom painter; current match in a
stronger color). **Enter** / **Shift-Enter** and the ▲▼ buttons move between matches and
scroll the current one into view. `[Aa]` toggles case sensitivity; `[.*]` toggles regex.

Search highlights live in the `Highlighter` layer; syntax styling lives in the
`StyledDocument` character attributes — the two layers compose and never overwrite each
other.

### New: `ui/editor/LineNumberGutter` (Swing)

The scroll pane's row-header view. Paints right-aligned line numbers in the editor font,
synced to the text area's metrics and viewport; width grows with the line count. Colors
from `EditorTheme`.

### New: `ui/editor/EditorTheme`

Resolves background, foreground, caret, selection, current-line tint, bracket tint, and the
per-`StyleKind` palette from `UIManager` (FlatLaf), choosing a light or dark palette by the
resolved background luminance. Re-resolved on `updateUI()` so a Burp light/dark switch
re-themes the editor. Provides the editor font (a monospaced font at Burp's editor size,
taken from `UIManager` where available).

### Current-line and bracket matching

Handled inside `Web3JsonEditor` via a `CaretListener`: tint the caret's line; when the caret
abuts a bracket, find its match by scanning with a depth counter and tint both. A
mismatched or unmatched bracket gets no highlight. Tints come from `EditorTheme`.

### Changed call sites

| Class | Change |
|-------|--------|
| `Web3RequestEditor` | `RawEditor` field → `Web3JsonEditor`. `setContents(byteArray(...))` → `setText(...)`; `getContents().getBytes()` → `getText()`; `requestEditor.selection()` → build `Selection` from `getSelectedText()`/`selectionStart()`. Editable, except read-only when `EditorMode.READ_ONLY`. |
| `Web3ResponseEditor` | Same swap, constructed non-editable. |
| `ui/CalldataCodecPanel` | Its two `RawEditor`s → `Web3JsonEditor` (both editable). The encoded-calldata editor holds hex, so the scanner degrades it to plain text. `readEditorContents` / `setContents` call sites updated to `getText` / `setText`. |

`Web3EditorTabProvider` is unchanged. `MontoyaApi` is still threaded in for `Logging`.

## Data flow (styling)

```
setText(json)  ──or──  user edit (debounced ~200ms)
  → JsonStyleScanner.scan(text)  → { spans[], parseError? }
  → apply StyleKind→attributes to StyledDocument (syntax layer)
  → if parseError: red underline + tooltip at offset (last-good spans kept)

Ctrl/Cmd-F → SearchBar
  → JsonSearchEngine.find(text, query, caseSensitive, regex) → ranges[]
  → paint ranges via Highlighter (search layer, composes over syntax layer)
```

## Burp integration semantics

- **`isModified()`** — a `DocumentListener` sets `modified=true` on user edits; `setText`
  resets it to `false` (the programmatic write is wrapped so it is not counted). This
  preserves the contract `Web3RequestEditor.getRequest()` depends on (re-encode only when
  the user actually edited).
- **`selectedData()`** — built from `getSelectedText()`; returns `null` when there is no
  selection, preserving today's `.orElse(null)`.
- **Read-only mode** — no caret edits; gutter, search, current-line and bracket highlighting
  remain available.

## Theme & fonts

Colors and font resolve from `UIManager`/FlatLaf via `EditorTheme`, re-resolved on
`updateUI()`. Token colors come from a small light/dark palette chosen by background
luminance so the editor tracks Burp's theme without per-key FlatLaf lookups for every span.

## Testing

Pure logic carries the tests; Swing wiring is thin glue verified manually in Burp.

New tests under `web3-decoder/src/test/java/com/nccgroup/web3decoder/ui/editor/`:

- **`JsonStyleScannerTest`** — for representative decoded payloads assert spans for each
  semantic rule: `function` value → `FUNCTION`; a `0x…40hex` value → `ADDRESS`; a longer
  `0x…` value → `HEX`; `status: "error"`/`"skipped"` and `reason` → `ERROR`; ordinary
  keys/strings/numbers/booleans → their lexical kinds. Cover nested objects/arrays and
  arrays of objects (multicall-shaped). Assert `ParseError` offset for a truncated/invalid
  body, and a single plain span for non-JSON hex input.
- **`JsonSearchEngineTest`** — literal matches; case-insensitive vs `caseSensitive`; regex
  matches (e.g. an address pattern); empty query → no matches; invalid regex → no matches,
  no throw; adjacent/overlapping handling; correct `Range` offsets.

Existing decoder/editor tests already cover the decode + re-encode round-trip the editors
feed, and remain unchanged.

## Docs to update

- `docs/ARCHITECTURE.md` — note the new `ui/editor` component in the Presentation layer
  (pure UI; the only async is an EDT debounce timer, no `SwingWorker`).
- `docs/PROJECT_STRUCTURE.md` — add the `ui/editor` package and its classes.

## Risks / notes

- `JTextPane` + `StyledDocument` is slower than a dedicated code editor on very large
  documents; acceptable here because Web3 payloads are small-to-moderate. If giant batches
  ever appear, folding/virtualization can be a later phase.
- Re-styling on every keystroke is wasteful; the ~200 ms debounce batches it. Styling runs
  on the EDT (no network), consistent with the project's threading model.
- Jackson token offsets: `getTokenLocation()` marks a token's start and `getCurrentLocation()`
  its end; string spans must include the surrounding quotes when mapping to document
  offsets — covered by `JsonStyleScannerTest`.
- No new dependency: Jackson and core Swing are already on the classpath; the commented-out
  `com.fifesoft:rsyntaxtextarea` line in `build.gradle` stays commented (can be removed).
```
