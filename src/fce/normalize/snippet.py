"""``snippet_hash`` — the deterministic dedup key for SAST/secret findings.

The Tier-2 SAST fingerprint keys on this hash (see ``dedupe/tier2_fingerprint``),
so it has two jobs that pull against each other:

- **Survive a reformat of the surrounding file.** Re-running a linter/formatter
  (``black``, ``prettier``) changes indentation, internal spacing, line breaks and
  trailing commas, and shifts line numbers. The hash must be invariant to all of
  that, or the same sink re-scanned later looks like a new finding.
- **Differ for a genuinely different sink.** ``execute(user_input)`` and
  ``execute(admin_input)`` two lines apart are different problems and must NOT
  collapse — a false merge hides a real vulnerability (principle P5).

**What we normalize (conservative on purpose):**
1. Strip comments — *string-aware* so a ``#`` / ``//`` inside a string literal is
   preserved (naive regex would corrupt the key). Language selects the syntax;
   ``language=None`` skips comment stripping entirely rather than guessing a marker
   (``#`` is a private-field sigil in JS, not a comment).
2. Drop whitespace **except** a single space kept between two word characters, so
   ``foo( a )`` and ``foo(a)`` converge but ``return foo`` never becomes
   ``returnfoo``.
3. Drop a trailing comma before a closing bracket (``sql,)`` -> ``sql)``) — the one
   ``black`` reformat that changes the token stream but never the meaning.

**What we deliberately do NOT do:** alpha-rename identifiers, normalize quote style,
or otherwise touch the token stream. Renaming locals would merge
``execute(user_input)`` with ``execute(admin_input)`` — a false merge. Quote-style
and deeper reformat differences change the tokens, so a changed snippet is treated
as *possibly* different (miss, never false-merge); Tier 3 (Phase 4) bridges those
under a human-reviewed band. Precision beats recall here.

The connector feeds ``snippet_hash`` the **bracket-balanced logical statement**
(``balanced_statement``), not a bare anchor line: hashing only the anchor line
would give ``cursor.execute(\\n query\\n)`` and ``cursor.execute(\\n other\\n)`` the
same key (both anchor to ``cursor.execute(``) — a false merge. Reconstructing the
whole statement keeps the argument in the key AND makes Bandit's one-line window
and Semgrep's multi-line region converge on the same text.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from hashlib import sha256

# Language families we strip comments for. Anything else -> whitespace-only
# normalization (no comment stripping), which is safe but slightly looser.
_CLIKE = {"js", "javascript", "ts", "typescript", "jsx", "tsx", "java", "go", "c", "cpp", "cs"}
_JS = {"js", "javascript", "ts", "typescript", "jsx", "tsx"}

_OPEN, _CLOSE = "([{", ")]}"
_WS_RUN = re.compile(r"\s+")
_TRAILING_COMMA = re.compile(r",(?=[)\]}])")


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _quotes(language: str | None) -> tuple[str, ...]:
    """String delimiters to skip over, longest-first so ``'''`` beats ``'``."""
    lang = (language or "").lower()
    if lang == "python":
        return ("'''", '"""', "'", '"')
    if lang in _JS:
        return ("'", '"', "`")
    return ("'", '"')


def _strip_comments(code: str, language: str) -> str:
    """Remove comments, treating string literals as opaque so a comment marker
    inside a string is preserved. Comments become a single space (token separator).
    """
    lang = language.lower()
    if lang == "python":
        line_tokens: tuple[str, ...] = ("#",)
        block: tuple[str, str] | None = None
    elif lang in _CLIKE:
        line_tokens = ("//",)
        block = ("/*", "*/")
    else:  # unknown language: caller shouldn't reach here, but don't corrupt input
        return code

    quotes = _quotes(language)
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        quote = next((q for q in quotes if code.startswith(q, i)), None)
        if quote:  # copy the whole string literal verbatim
            out.append(quote)
            i += len(quote)
            while i < n:
                if code[i] == "\\" and len(quote) == 1:  # escape only in single-char quotes
                    out.append(code[i : i + 2])
                    i += 2
                    continue
                if code.startswith(quote, i):
                    out.append(quote)
                    i += len(quote)
                    break
                out.append(code[i])
                i += 1
            continue
        if block and code.startswith(block[0], i):
            end = code.find(block[1], i + len(block[0]))
            i = n if end == -1 else end + len(block[1])
            out.append(" ")
            continue
        if any(code.startswith(t, i) for t in line_tokens):
            nl = code.find("\n", i)
            i = n if nl == -1 else nl
            out.append(" ")
            continue
        out.append(code[i])
        i += 1
    return "".join(out)


def _normalize_ws(code: str) -> str:
    """Collapse whitespace to a single space, then drop spaces not flanked by two
    word characters, and strip trailing commas before closing brackets."""
    s = _WS_RUN.sub(" ", code).strip()
    out: list[str] = []
    for i, ch in enumerate(s):
        if ch == " ":
            left = out[-1] if out else ""
            right = s[i + 1] if i + 1 < len(s) else ""
            if _is_word(left) and _is_word(right):
                out.append(" ")
            # else: whitespace adjacent to punctuation — drop it
        else:
            out.append(ch)
    return _TRAILING_COMMA.sub("", "".join(out))


def snippet_hash(code: str | None, *, language: str | None = None) -> str | None:
    """Return a reformat-invariant hex digest of a code fragment, or ``None`` if it
    is empty after normalization (the caller then leaves ``snippet_hash=None`` and
    the finding routes to the counted unfingerprintable bucket — never a merge on an
    empty key)."""
    if not code:
        return None
    stripped = _strip_comments(code, language) if language else code
    norm = _normalize_ws(stripped)
    if not norm:
        return None
    return sha256(norm.encode("utf-8")).hexdigest()


def _bracket_depth(text: str, quotes: Sequence[str]) -> int:
    """Net ``()[]{}`` nesting over ``text``, skipping bracket chars inside strings."""
    depth, i, n = 0, 0, len(text)
    while i < n:
        quote = next((q for q in quotes if text.startswith(q, i)), None)
        if quote:
            i += len(quote)
            while i < n:
                if text[i] == "\\" and len(quote) == 1:
                    i += 2
                    continue
                if text.startswith(quote, i):
                    i += len(quote)
                    break
                i += 1
            continue
        if text[i] in _OPEN:
            depth += 1
        elif text[i] in _CLOSE:
            depth -= 1
        i += 1
    return depth


def balanced_statement(
    lines: Sequence[str], start: int, *, language: str | None = None, max_lines: int = 40
) -> str:
    """Join physical lines from ``start`` until ``()[]{}`` brackets balance, so a
    multi-line call is captured as one logical statement.

    This is what makes Bandit (which reports a single ``line_number``) and Semgrep
    (which reports a multi-line ``region``) converge on the same text for the same
    sink. Best-effort and string-aware: stops when the running depth returns to
    <= 0 after the first line, at end of input, or after ``max_lines`` (a defence
    against an unbalanced fragment consuming everything).
    """
    if start < 0 or start >= len(lines):
        return ""
    quotes = _quotes(language)
    collected: list[str] = []
    depth = 0
    for line in lines[start : start + max_lines]:
        collected.append(line)
        depth += _bracket_depth(line, quotes)
        if depth <= 0:
            break
    return "\n".join(collected)
