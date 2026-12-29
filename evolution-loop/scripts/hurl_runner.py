#!/usr/bin/env python3
"""Zero-dependency Hurl test runner for RealWorld upstream conformance suites.

Executes unmodified upstream `.hurl` files against an HTTP server.
Supports:
- Comments (`# ...`) and `{{var}}` template interpolation (including `--host` and `--uid`).
- HTTP methods `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, request headers, and JSON bodies.
- Status code checks (`HTTP <code>`).
- `[Captures]` (`name: jsonpath "<expr>"`).
- `[Asserts]` (`jsonpath "<expr>" <predicate>`), including `==`, `!=`, `>=`, `contains`,
  `count == N`, `count >= N`, `exists`, `not exists`, `isString`, `isList`, `isInteger`,
  `isBoolean`, `not isEmpty`, `matches "<regex>"`, wildcard `.*`, and `$[?count($.*) == N]`.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple


class MissingType:
    pass


MISSING = MissingType()


@dataclass
class Step:
    file: str
    line_no: int
    comment: str
    method: str
    url: str
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: Optional[str] = None
    expected_status: int = 200
    asserts: List[Tuple[int, str]] = field(default_factory=list)
    captures: List[Tuple[int, str, str]] = field(default_factory=list)


METHOD_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(\S+)\s*$")
HTTP_RE = re.compile(r"^HTTP(?:/1\.[01])?\s+(\d{3})\s*$")
HEADER_RE = re.compile(r"^([A-Za-z0-9-]+)\s*:\s*(.*)$")
CAPTURE_RE = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*jsonpath\s+"([^"]+)"\s*$')
ASSERT_RE = re.compile(r'^jsonpath\s+"([^"]+)"\s+(.*)$')


def parse_hurl(path: str) -> List[Step]:
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    steps: List[Step] = []
    i = 0
    n = len(lines)
    last_comment = ""

    while i < n:
        raw = lines[i].rstrip("\r\n")
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            last_comment = stripped.lstrip("#").strip()
            i += 1
            continue

        m = METHOD_RE.match(stripped)
        if not m:
            raise ValueError(f"{path}:{i+1}: expected HTTP request line, got: {raw!r}")

        step = Step(
            file=path,
            line_no=i + 1,
            comment=last_comment,
            method=m.group(1),
            url=m.group(2),
        )
        last_comment = ""
        i += 1

        # Request headers (until body, HTTP line, or blank line before HTTP)
        body_lines: List[str] = []
        in_body = False
        while i < n:
            raw = lines[i].rstrip("\r\n")
            stripped = raw.strip()
            if not in_body:
                if HTTP_RE.match(stripped):
                    break
                if not stripped:
                    i += 1
                    continue
                if stripped.startswith("{") or stripped.startswith("["):
                    in_body = True
                    body_lines.append(raw)
                    i += 1
                    continue
                hm = HEADER_RE.match(stripped)
                if hm:
                    step.headers.append((hm.group(1), hm.group(2)))
                    i += 1
                    continue
                raise ValueError(f"{path}:{i+1}: unexpected line in request section: {raw!r}")
            else:
                if HTTP_RE.match(stripped):
                    break
                body_lines.append(raw)
                i += 1

        if body_lines:
            step.body = "\n".join(body_lines).strip()

        if i >= n:
            raise ValueError(f"{path}:{step.line_no}: missing HTTP status line")
        hm = HTTP_RE.match(lines[i].strip())
        if not hm:
            raise ValueError(f"{path}:{i+1}: expected HTTP status, got: {lines[i]!r}")
        step.expected_status = int(hm.group(1))
        i += 1

        # Response sections: [Asserts], [Captures]
        section: Optional[str] = None
        while i < n:
            raw = lines[i].rstrip("\r\n")
            stripped = raw.strip()
            if not stripped:
                i += 1
                continue
            if stripped.startswith("#"):
                # Might be comment for next step or comment inside section; peek ahead
                # If a request line follows comments, end this step.
                j = i
                while j < n and (not lines[j].strip() or lines[j].strip().startswith("#")):
                    j += 1
                if j >= n or METHOD_RE.match(lines[j].strip()):
                    break
                i += 1
                continue
            if METHOD_RE.match(stripped):
                break
            if stripped == "[Asserts]":
                section = "asserts"
                i += 1
                continue
            if stripped == "[Captures]":
                section = "captures"
                i += 1
                continue
            if section == "asserts":
                step.asserts.append((i + 1, stripped))
                i += 1
                continue
            if section == "captures":
                cm = CAPTURE_RE.match(stripped)
                if not cm:
                    raise ValueError(f"{path}:{i+1}: unsupported capture: {raw!r}")
                step.captures.append((i + 1, cm.group(1), cm.group(2)))
                i += 1
                continue
            raise ValueError(f"{path}:{i+1}: unexpected line after HTTP status: {raw!r}")

        steps.append(step)

    return steps


VAR_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


def interpolate(text: str, vars_map: dict) -> str:
    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key not in vars_map:
            raise KeyError(f"undefined Hurl variable {{{{{key}}}}}")
        return str(vars_map[key])

    return VAR_RE.sub(repl, text)


def eval_jsonpath(doc: Any, expr: str) -> Any:
    """Evaluate the subset of JSONPath expressions used by RealWorld Hurl tests."""
    # Special RealWorld top-level key count filter: $[?count($.*) == N]
    m_top = re.fullmatch(r"\$\[\?count\(\$\.\*\)\s*==\s*(\d+)\]", expr)
    if m_top:
        expected = int(m_top.group(1))
        if isinstance(doc, dict) and len(doc) == expected:
            return doc
        return MISSING

    if expr == "$":
        return doc
    if expr == "$.*":
        if isinstance(doc, dict):
            return list(doc.values())
        if isinstance(doc, list):
            return list(doc)
        return MISSING

    if not expr.startswith("$"):
        raise ValueError(f"unsupported jsonpath: {expr!r}")

    pos = 1
    cur = doc
    while pos < len(expr):
        ch = expr[pos]
        if ch == ".":
            pos += 1
            if pos < len(expr) and expr[pos] == "*":
                pos += 1
                if isinstance(cur, dict):
                    cur = list(cur.values())
                elif isinstance(cur, list):
                    cur = list(cur)
                else:
                    return MISSING
            else:
                start = pos
                while pos < len(expr) and expr[pos] not in ".[":
                    pos += 1
                key = expr[start:pos]
                if isinstance(cur, dict) and key in cur:
                    cur = cur[key]
                else:
                    return MISSING
        elif ch == "[":
            end = expr.index("]", pos)
            idx_str = expr[pos + 1 : end]
            pos = end + 1
            idx = int(idx_str)
            if isinstance(cur, list) and 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return MISSING
        else:
            raise ValueError(f"unsupported jsonpath token at {pos} in {expr!r}")
    return cur


def parse_rhs_value(raw_rhs: str, vars_map: dict) -> Any:
    s = raw_rhs.strip()
    # Direct bare variable reference: preserve typed captured value (e.g. int comment_id)
    m_var = re.fullmatch(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", s)
    if m_var:
        key = m_var.group(1)
        if key not in vars_map:
            raise KeyError(f"undefined Hurl variable {{{{{key}}}}}")
        return vars_map[key]

    interp = interpolate(s, vars_map)
    return json.loads(interp)


def check_assert(doc: Any, expr: str, predicate: str, vars_map: dict) -> Tuple[bool, str]:
    val = eval_jsonpath(doc, expr)
    pred = predicate.strip()

    if pred == "exists":
        return (val is not MISSING), f"expected {expr} to exist"
    if pred == "not exists":
        return (val is MISSING), f"expected {expr} not to exist, got {val!r}"
    if val is MISSING:
        return False, f"jsonpath {expr} did not match (missing) for predicate `{pred}`"

    if pred == "isString":
        return isinstance(val, str), f"expected string, got {val!r}"
    if pred == "isList":
        return isinstance(val, list), f"expected list, got {val!r}"
    if pred == "isBoolean":
        return isinstance(val, bool), f"expected bool, got {val!r}"
    if pred == "isInteger":
        return isinstance(val, int) and not isinstance(val, bool), f"expected int, got {val!r}"
    if pred == "not isEmpty":
        if isinstance(val, (str, list, dict)):
            return len(val) > 0, f"expected non-empty, got {val!r}"
        return False, f"expected non-empty collection/string, got {val!r}"

    if pred.startswith("count == "):
        expected = int(pred[len("count == ") :].strip())
        if isinstance(val, (list, dict, str)):
            return len(val) == expected, f"expected count == {expected}, got {len(val)} ({val!r})"
        return False, f"cannot count {val!r}"

    if pred.startswith("count >= "):
        expected = int(pred[len("count >= ") :].strip())
        if isinstance(val, (list, dict, str)):
            return len(val) >= expected, f"expected count >= {expected}, got {len(val)} ({val!r})"
        return False, f"cannot count {val!r}"

    if pred.startswith("== "):
        expected = parse_rhs_value(pred[3:], vars_map)
        ok = type(val) is type(expected) and val == expected
        return ok, f"expected == {expected!r}, got {val!r}"

    if pred.startswith("!= "):
        expected = parse_rhs_value(pred[3:], vars_map)
        ok = not (type(val) is type(expected) and val == expected)
        return ok, f"expected != {expected!r}, got {val!r}"

    if pred.startswith(">= "):
        expected = int(pred[3:].strip())
        ok = isinstance(val, (int, float)) and not isinstance(val, bool) and val >= expected
        return ok, f"expected >= {expected}, got {val!r}"

    if pred.startswith("contains "):
        needle = parse_rhs_value(pred[len("contains ") :], vars_map)
        if isinstance(val, (list, str)):
            return needle in val, f"expected {val!r} to contain {needle!r}"
        return False, f"cannot check contains on {val!r}"

    if pred.startswith("matches "):
        pattern = parse_rhs_value(pred[len("matches ") :], vars_map)
        if isinstance(val, str) and isinstance(pattern, str):
            return re.search(pattern, val) is not None, f"expected {val!r} to match /{pattern}/"
        return False, f"cannot apply matches to {val!r}"

    raise ValueError(f"unsupported predicate: {pred!r}")


def run_file(path: str, host: str, uid: str, extra_vars: Optional[dict] = None) -> int:
    steps = parse_hurl(path)
    vars_map: dict = {"host": host.rstrip("/"), "uid": uid}
    if extra_vars:
        vars_map.update(extra_vars)

    for idx, step in enumerate(steps, 1):
        url = interpolate(step.url, vars_map)
        headers = {k: interpolate(v, vars_map) for k, v in step.headers}
        data: Optional[bytes] = None
        if step.body is not None:
            body_str = interpolate(step.body, vars_map)
            data = body_str.encode("utf-8")
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=step.method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                status = resp.status
                raw_body = resp.read()
        except urllib.error.HTTPError as e:
            status = e.code
            raw_body = e.read()

        body_text = raw_body.decode("utf-8", errors="replace")
        if status != step.expected_status:
            print(
                f"FAIL {path}:{step.line_no} (step {idx}: {step.comment or step.method + ' ' + url})\n"
                f"  expected HTTP {step.expected_status}, got HTTP {status}\n"
                f"  response body: {body_text}",
                file=sys.stderr,
            )
            return 1

        doc: Any = None
        if step.asserts or step.captures:
            try:
                doc = json.loads(body_text)
            except json.JSONDecodeError as e:
                print(
                    f"FAIL {path}:{step.line_no} (step {idx}): invalid JSON body: {e}\n"
                    f"  response body: {body_text}",
                    file=sys.stderr,
                )
                return 1

        for line_no, raw_assert in step.asserts:
            am = ASSERT_RE.match(raw_assert)
            if not am:
                raise ValueError(f"{path}:{line_no}: unsupported assert: {raw_assert!r}")
            ok, detail = check_assert(doc, am.group(1), am.group(2), vars_map)
            if not ok:
                print(
                    f"FAIL {path}:{line_no} (step {idx}: {step.comment or step.method + ' ' + url})\n"
                    f"  assert: {raw_assert}\n"
                    f"  reason: {detail}\n"
                    f"  response body: {body_text}",
                    file=sys.stderr,
                )
                return 1

        for line_no, var_name, expr in step.captures:
            val = eval_jsonpath(doc, expr)
            if val is MISSING:
                print(
                    f"FAIL {path}:{line_no} (step {idx}): capture `{var_name}` from `{expr}` missing\n"
                    f"  response body: {body_text}",
                    file=sys.stderr,
                )
                return 1
            vars_map[var_name] = val

    print(f"PASS {path} ({len(steps)} requests)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run upstream Hurl test files.")
    parser.add_argument("--host", required=True, help="Base URL, e.g. http://127.0.0.1:12345")
    parser.add_argument("--uid", default="1001", help="Unique test run suffix for {{uid}}")
    parser.add_argument(
        "--var",
        action="append",
        default=[],
        help="Additional Hurl variable in key=value form (repeatable)",
    )
    parser.add_argument("files", nargs="+", help="Path(s) to .hurl test files")
    args = parser.parse_args()

    extra_vars = {}
    for item in args.var:
        if "=" not in item:
            raise ValueError(f"invalid --var {item!r}, expected key=value")
        k, v = item.split("=", 1)
        extra_vars[k] = v

    for path in args.files:
        rc = run_file(path, args.host, args.uid, extra_vars)
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
