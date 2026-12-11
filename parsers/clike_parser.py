"""Lightweight C / C++ / JavaScript / TypeScript parser (standard library only).

Reuses brace/comment masking from `java_parser` and outputs the same
`schemas/parse_output.schema.json` contract so Phase 3 crypto detection and
call-graph construction handle C, C++, JS, and TS uniformly.
"""
from __future__ import annotations

from bisect import bisect_right
import re

from .java_parser import (
    CALL_RE,
    KEYWORDS as JAVA_KEYWORDS,
    NEW_RE,
    _braces,
    _mask,
    _match_paren,
    _next_word,
    _prev_char,
    _prev_word,
    _split_top,
)
from .python_parser import MAX_LITERAL_LEN, empty_result

LANG_CONFIG: dict[str, dict] = {
    "c": {
        "parser": "c-light",
        "kind": "c_like",
        "type_re": re.compile(r"\b(struct|union|enum)\s+([A-Za-z_]\w*)"),
    },
    "cpp": {
        "parser": "cpp-light",
        "kind": "c_like",
        "type_re": re.compile(r"\b(class|struct|enum)\s+([A-Za-z_]\w*)"),
    },
    "javascript": {
        "parser": "js-light",
        "kind": "js_like",
        "type_re": re.compile(r"\b(class)\s+([A-Za-z_$][\w$]*)"),
    },
    "typescript": {
        "parser": "ts-light",
        "kind": "js_like",
        "type_re": re.compile(r"\b(class|interface|enum)\s+([A-Za-z_$][\w$]*)"),
    },
}

CLIKE_KEYWORDS = JAVA_KEYWORDS | {
    "sizeof", "typedef", "struct", "union", "enum", "typeof", "delete",
    "await", "async", "function", "export", "import", "from", "const", "let", "var",
}

_INCLUDE_RE = re.compile(r'^[ \t]*#\s*include\s*([<"])([^>"]+)[>"]', re.M)
_ES_DEFAULT_IMPORT_RE = re.compile(
    r'^[ \t]*import\s+([A-Za-z_$][\w$]*)\s+from\s+["\']([^"\']+)["\']', re.M
)
_ES_NS_IMPORT_RE = re.compile(
    r'^[ \t]*import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+["\']([^"\']+)["\']', re.M
)
_ES_NAMED_IMPORT_RE = re.compile(
    r'^[ \t]*import\s+\{([^}]+)\}\s+from\s+["\']([^"\']+)["\']', re.M
)
_CJS_REQUIRE_RE = re.compile(
    r'(?:const|let|var)\s+([A-Za-z_$][\w$]*|\{[^}]+\})\s*=\s*require\(\s*["\']([^"\']+)["\']\s*\)'
)
_ARROW_FN_RE = re.compile(
    r'(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(([^)]*)\)\s*(?::\s*[\w.<>\[\]| ]+)?\s*=>'
)
_JS_STR_RE = re.compile(r'^(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\')$', re.S)
_INT_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)[uUlL]*$")


def _literal(text: str):
    t = text.strip()
    m = _JS_STR_RE.match(t)
    if m:
        val = m.group(1) if m.group(1) is not None else m.group(2)
        return val[:MAX_LITERAL_LEN]
    if _INT_RE.match(t):
        try:
            return int(t.rstrip("uUlL"), 0)
        except ValueError:
            return None
    return None


def _line_index(src: str) -> list[int]:
    lines = [0]
    for idx, ch in enumerate(src):
        if ch == "\n":
            lines.append(idx + 1)
    return lines


def _line_of(lines: list[int], offset: int) -> int:
    return bisect_right(lines, offset)


def _extract_imports(src: str, kind: str) -> tuple[list[dict], dict[str, str]]:
    imports: list[dict] = []
    aliases: dict[str, str] = {}

    if kind == "c_like":
        for m in _INCLUDE_RE.finditer(src):
            mod = m.group(2).strip()
            imports.append({"module": mod, "name": None, "alias": None})
        return imports, aliases

    for m in _ES_DEFAULT_IMPORT_RE.finditer(src):
        alias, mod = m.group(1), m.group(2)
        imports.append({"module": mod, "name": None, "alias": alias})
        aliases[alias] = mod

    for m in _ES_NS_IMPORT_RE.finditer(src):
        alias, mod = m.group(1), m.group(2)
        imports.append({"module": mod, "name": "*", "alias": alias})
        aliases[alias] = mod

    for m in _ES_NAMED_IMPORT_RE.finditer(src):
        raw_names, mod = m.group(1), m.group(2)
        for item in raw_names.split(","):
            part = item.strip()
            if not part:
                continue
            if " as " in part:
                orig, alias = [p.strip() for p in part.split(" as ", 1)]
            else:
                orig, alias = part, part
            imports.append({"module": mod, "name": orig, "alias": alias if alias != orig else None})
            aliases[alias] = f"{mod}.{orig}"

    for m in _CJS_REQUIRE_RE.finditer(src):
        lhs, mod = m.group(1).strip(), m.group(2)
        if lhs.startswith("{") and lhs.endswith("}"):
            for item in lhs[1:-1].split(","):
                name = item.strip().split(":")[0].strip()
                if name:
                    imports.append({"module": mod, "name": name, "alias": None})
                    aliases[name] = f"{mod}.{name}"
        else:
            imports.append({"module": mod, "name": None, "alias": lhs})
            aliases[lhs] = mod

    return imports, aliases


def _resolve_call(name: str, aliases: dict[str, str]) -> str:
    head, *rest = name.split(".", 1)
    if head in aliases:
        base = aliases[head]
        return f"{base}.{rest[0]}" if rest else base
    return name


def _clean_params(raw_params: str) -> list[str]:
    if not raw_params.strip() or raw_params.strip() == "void":
        return []
    params: list[str] = []
    for part in raw_params.split(","):
        cleaned = part.split("=")[0].strip()
        cleaned = cleaned.split(":")[0].strip()  # TS type annotation
        tokens = re.findall(r"[A-Za-z_$][\w$]*", cleaned)
        if tokens:
            params.append(tokens[-1])
    return params


def _scan_calls(
    src: str,
    masked: str,
    start: int,
    end: int,
    lines: list[int],
    aliases: dict[str, str],
    skip_spans: list[tuple[int, int]],
) -> list[dict]:
    """Extract call expressions inside [start, end), excluding inner function spans."""
    calls: list[dict] = []

    def _in_skipped(pos: int) -> bool:
        return any(a <= pos < b for a, b in skip_spans)

    seen_pos: set[int] = set()

    for m in NEW_RE.finditer(masked, start, end):
        if _in_skipped(m.start()):
            continue
        open_paren = masked.find("(", m.start())
        if open_paren == -1 or open_paren >= end:
            continue
        close_paren = _match_paren(masked, open_paren)
        if close_paren == -1:
            continue
        seen_pos.add(m.start())
        raw_name = m.group(1)
        raw_args = src[open_paren + 1 : close_paren]
        args = [_literal(raw_args[a:b]) for a, b in _split_top(raw_args, False)]
        calls.append({
            "name": raw_name,
            "resolved": _resolve_call(raw_name, aliases),
            "kind": "new",
            "line": _line_of(lines, m.start()),
            "args": args,
            "kwargs": {},
        })

    for m in CALL_RE.finditer(masked, start, end):
        if _in_skipped(m.start()):
            continue
        raw_name = re.sub(r"\s+", "", m.group(1))
        short = raw_name.split(".")[-1]
        if short in CLIKE_KEYWORDS or short in {"if", "for", "while", "switch", "catch"}:
            continue
        if _prev_word(masked, m.start()) in {"new", "function"}:
            continue
        open_paren = m.end() - 1
        close_paren = _match_paren(masked, open_paren)
        if close_paren == -1:
            continue
        _, nxt_word = _next_word(masked, close_paren + 1)
        nxt_ch, _ = _next_word(masked, close_paren + 1)
        if nxt_ch == "{" or nxt_word == "=>":
            continue
        raw_args = src[open_paren + 1 : close_paren]
        args = [_literal(raw_args[a:b]) for a, b in _split_top(raw_args, False)]
        calls.append({
            "name": raw_name,
            "resolved": _resolve_call(raw_name, aliases),
            "kind": "call",
            "line": _line_of(lines, m.start()),
            "args": args,
            "kwargs": {},
        })

    calls.sort(key=lambda c: c["line"])
    return calls


def parse_clike(source: str, path: str, language: str) -> dict:
    """Parse C, C++, JavaScript, or TypeScript source into the Phase 2 contract."""
    cfg = LANG_CONFIG[language]
    result = empty_result(path, language, cfg["parser"])
    try:
        masked = _mask(source)
        # Mask JS template literals (`...`) if JS/TS so braces inside don't confuse _braces.
        if cfg["kind"] == "js_like" and "`" in masked:
            chars = list(masked)
            i = 0
            n = len(chars)
            while i < n:
                if chars[i] == "`":
                    j = i + 1
                    while j < n and chars[j] != "`":
                        if chars[j] == "\\":
                            j += 2
                            continue
                        if chars[j] not in "\r\n":
                            chars[j] = "_"
                        j += 1
                    i = j + 1
                else:
                    i += 1
            masked = "".join(chars)

        lines = _line_index(source)
        depth, pairs = _braces(masked)
        imports, aliases = _extract_imports(source, cfg["kind"])
        result["imports"] = imports

        # 1. Classes / structs
        classes: list[dict] = []
        class_spans: list[tuple[int, int, str]] = []
        for m in cfg["type_re"].finditer(masked):
            kind_kw, name = m.group(1), m.group(2)
            brace_open = masked.find("{", m.end())
            if brace_open == -1 or brace_open not in pairs:
                continue
            # Ensure no semicolon before '{' (forward declaration in C/C++)
            if ";" in masked[m.end() : brace_open]:
                continue
            brace_close = pairs[brace_open]
            classes.append({
                "name": name,
                "qualname": name,
                "kind": kind_kw,
                "line": _line_of(lines, m.start()),
                "end_line": _line_of(lines, brace_close),
                "bases": [],
            })
            class_spans.append((brace_open, brace_close, name))
        result["classes"] = classes

        # 2. Functions & methods
        raw_funcs: list[tuple[int, int, str, str | None, str, list[str]]] = []
        seen_bodies: set[int] = set()

        # Arrow functions: const foo = (a, b) => { ... }
        if cfg["kind"] == "js_like":
            for m in _ARROW_FN_RE.finditer(masked):
                fn_name = m.group(1)
                params = _clean_params(m.group(2))
                brace_open = masked.find("{", m.end())
                if brace_open == -1 or brace_open not in pairs:
                    continue
                if masked[m.end() : brace_open].strip():
                    continue
                brace_close = pairs[brace_open]
                seen_bodies.add(brace_open)
                raw_funcs.append((m.start(), brace_close, fn_name, None, "function", params))

        # Standard functions/methods: [type] name(params) { ... }
        for m in CALL_RE.finditer(masked):
            fn_name = re.sub(r"\s+", "", m.group(1))
            short = fn_name.split(".")[-1]
            if short in CLIKE_KEYWORDS:
                continue
            open_paren = m.end() - 1
            close_paren = _match_paren(masked, open_paren)
            if close_paren == -1:
                continue
            # Look past optional TS return type `: Type` or C++ `const`/`override`
            tail_search_end = min(len(masked), close_paren + 120)
            brace_open = -1
            for idx in range(close_paren + 1, tail_search_end):
                ch = masked[idx]
                if ch == "{":
                    brace_open = idx
                    break
                if ch in ";()=":
                    break
            if brace_open == -1 or brace_open not in pairs or brace_open in seen_bodies:
                continue
            # Ignore calls like `if (...) {` or `foo(...)` inside expressions
            if _prev_char(masked, m.start()) in "=,(+*/&|":
                continue

            brace_close = pairs[brace_open]
            seen_bodies.add(brace_open)

            enclosing_class = None
            for cs, ce, cname in class_spans:
                if cs < m.start() < ce and depth[m.start()] == depth[cs] + 1:
                    enclosing_class = cname
                    break

            fn_kind = "constructor" if enclosing_class and short == enclosing_class else (
                "method" if enclosing_class else "function"
            )
            params = _clean_params(source[open_paren + 1 : close_paren])
            raw_funcs.append((m.start(), brace_close, short, enclosing_class, fn_kind, params))

        raw_funcs.sort(key=lambda item: item[0])
        fn_spans = [(s, e) for s, e, *_ in raw_funcs]

        counts: dict[str, int] = {}
        for idx, (start, end, name, cls, fn_kind, params) in enumerate(raw_funcs):
            qualname = f"{cls}.{name}" if cls else name
            counts[qualname] = counts.get(qualname, 0) + 1
            fn_id = qualname if counts[qualname] == 1 else f"{qualname}#{counts[qualname]}"
            inner_spans = [
                (s2, e2) for j, (s2, e2) in enumerate(fn_spans)
                if j != idx and start < s2 and e2 < end
            ]
            body_start = masked.find("{", start)
            calls = _scan_calls(source, masked, body_start + 1, end, lines, aliases, inner_spans)
            result["functions"].append({
                "id": fn_id,
                "qualname": qualname,
                "name": name,
                "class": cls,
                "kind": fn_kind,
                "line": _line_of(lines, start),
                "end_line": _line_of(lines, end),
                "params": params,
                "calls": calls,
            })

        result["module_calls"] = _scan_calls(
            source, masked, 0, len(source), lines, aliases, fn_spans
        )
    except Exception as exc:
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    return result


def parse_c(source: str, path: str) -> dict:
    return parse_clike(source, path, "c")


def parse_cpp(source: str, path: str) -> dict:
    return parse_clike(source, path, "cpp")


def parse_javascript(source: str, path: str) -> dict:
    return parse_clike(source, path, "javascript")


def parse_typescript(source: str, path: str) -> dict:
    return parse_clike(source, path, "typescript")
