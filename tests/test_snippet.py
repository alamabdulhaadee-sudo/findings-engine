"""snippet_hash: reformat-invariant but sink-specific (Phase 3).

The two load-bearing properties, tested directly: the hash survives a reformat of
the surrounding file (whitespace, indentation, added comments, black's trailing
comma) yet differs for a genuinely different sink. Plus the multi-line trap that
killed the naive "hash the anchor line" design: two different multi-line sinks
must NOT collapse.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from fce.normalize.snippet import balanced_statement, snippet_hash


def test_reformat_invariance_same_hash() -> None:
    base = snippet_hash("cursor.execute(sql)", language="python")
    assert base is not None
    variants = [
        "cursor.execute( sql )",  # internal spacing
        "cursor . execute ( sql )",  # spaces around punctuation
        "cursor.execute(\n    sql\n)",  # line reflow
        "    cursor.execute(sql)",  # reindented
        "cursor.execute(sql)  # run the query",  # trailing comment
        "# fetch rows\ncursor.execute(sql)",  # leading comment line
        "cursor.execute(\n    sql,\n)",  # black-style trailing comma
    ]
    for v in variants:
        assert snippet_hash(v, language="python") == base, v


def test_different_sink_differs() -> None:
    a = snippet_hash("cursor.execute(sql)", language="python")
    assert a != snippet_hash("cursor.execute(other)", language="python")
    assert snippet_hash("os.system(cmd)", language="python") != snippet_hash(
        "subprocess.call(cmd)", language="python"
    )


def test_multiline_sink_no_false_merge() -> None:
    """The whole reason the anchor-line design was rejected: two different sinks
    that share an anchor line must produce different hashes."""
    a = balanced_statement(["cursor.execute(", "    query,", ")"], 0, language="python")
    b = balanced_statement(["cursor.execute(", "    other,", ")"], 0, language="python")
    assert snippet_hash(a, language="python") != snippet_hash(b, language="python")


def test_multiline_cross_tool_convergence() -> None:
    """Bandit's 1-line window and Semgrep's multi-line region over the SAME call
    reconstruct to the same statement -> same hash (this is how they merge)."""
    file_lines = [
        "def run(db, q):",
        "    cursor.execute(",
        "        q,",
        "    )",
        "    return cursor.fetchall()",
    ]
    bandit_stmt = balanced_statement(file_lines, 1, language="python")  # anchors line 2
    semgrep_region = "cursor.execute(\n        q,\n    )"  # region snippet.text
    assert snippet_hash(bandit_stmt, language="python") == snippet_hash(
        semgrep_region, language="python"
    )


def test_comment_marker_inside_string_is_preserved() -> None:
    """A '#' inside a string literal is data, not a comment — proves the scanner is
    string-aware, not a naive regex that would strip it."""
    with_hash = snippet_hash('token = "# not a comment"', language="python")
    without = snippet_hash('token = ""', language="python")
    assert with_hash is not None and with_hash != without


def test_js_line_comment_and_hash_not_stripped() -> None:
    # '//' is a comment in JS; '#' is NOT (it's a private field), so it must survive.
    base = snippet_hash("query(sql)", language="js")
    assert base == snippet_hash("query(sql) // run it", language="js")
    # '#secret' (private field) must not be treated as a comment, so it stays
    # distinct from the public 'secret'.
    private_field = snippet_hash("this.#secret", language="js")
    assert private_field is not None
    assert private_field != snippet_hash("this.secret", language="js")


def test_empty_or_whitespace_is_none() -> None:
    assert snippet_hash("", language="python") is None
    assert snippet_hash("   \n\t  ", language="python") is None
    assert snippet_hash("   # only a comment\n", language="python") is None
    assert snippet_hash(None) is None


def test_language_none_skips_comment_stripping() -> None:
    # Unknown language: don't guess a comment marker. '#' is kept verbatim.
    assert snippet_hash("a # b") != snippet_hash("a", language="python")
    # but whitespace normalization still applies
    assert snippet_hash("foo( a )") == snippet_hash("foo(a)")


_WS = st.text(alphabet=" \t\n", min_size=0, max_size=4)


@given(indent=st.text(alphabet=" \t", min_size=0, max_size=8), gap=_WS)
def test_reindent_is_invariant(indent: str, gap: str) -> None:
    """Property: re-indenting and re-spacing a statement never changes its hash."""
    original = "result = compute(alpha, beta)"
    reformatted = f"{indent}result{gap}={gap}compute(alpha,{gap}beta)"
    assert snippet_hash(original, language="python") == snippet_hash(reformatted, language="python")
