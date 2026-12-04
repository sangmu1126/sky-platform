"""Deterministic conversion of Node apps that use better-sqlite3, node:sqlite or sqlite3.

Only the module specifiers change: ``require('better-sqlite3')`` (or an ESM import)
points at a bundled entry next to the project root that exposes the same API on
PostgreSQL (assets/runtime/sky-sqlite-compat.cjs). The checks mirror the Python
converter: every literal SQL string given to prepare/exec/run/get/all/each/pragma
goes through the same translator (the Node port is parity-tested against it),
SQLite-only APIs, in-memory or read-only databases, several database files,
TypeScript sources and ORMs are refused with their file and line, and nothing is
changed unless the whole application passes. Application code is never executed.

The synchronous drivers stay synchronous (a worker thread holds the PostgreSQL
connection and the caller waits), so each query now costs a network round trip
while blocking the event loop as before. The dependency lock must be regenerated
after ``pg`` is added to package.json.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
from pathlib import Path

from assets import ASSET_ROOT

CORE = "sky-sqlite-compat.cjs"
ENTRIES = {
    "better-sqlite3": ("sky-better-sqlite3.cjs", "module.exports = require('./sky-sqlite-compat.cjs').Database;\n"),
    "node:sqlite": (
        "sky-node-sqlite.cjs",
        "const compat = require('./sky-sqlite-compat.cjs');\n"
        "exports.DatabaseSync = compat.DatabaseSync;\nexports.StatementSync = compat.StatementSync;\n",
    ),
    "sqlite3": ("sky-sqlite3.cjs", "module.exports = require('./sky-sqlite-compat.cjs').sqlite3;\n"),
}
PG_DEPENDENCY = "^8.16.3"
_SOURCES = {".js", ".cjs", ".mjs"}
_TYPESCRIPT = {".ts", ".tsx", ".mts", ".cts"}
EXCLUDED = {"node_modules", ".git", "dist", "build", "coverage", "vendor", "tests", "test", "__tests__"}
_REFUSED = {"sqlite", "sqlite-async", "sql.js", "knex", "sequelize", "typeorm", "@prisma/client", "drizzle-orm",
            "kysely", "@libsql/client", "better-sqlite3-multiple-ciphers"}
_IMPORTS = re.compile(  # each alternative has its own quote group: (quote, specifier) x 3
    r"""\brequire\s*\(\s*(['"])([^'"\n]+)\1\s*\)|\bfrom\s*(['"])([^'"\n]+)\3"""
    r"""|\bimport\s*(?:\(\s*)?(['"])([^'"\n]+)\5""")
_TRIVIA = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`")
_SQL_CALL = re.compile(r"\.(prepare|exec|run|get|all|each|pragma)\s*\(\s*")
_SQL_START = re.compile(
    r"\s*(?:--[^\n]*\n\s*)*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH|PRAGMA|BEGIN|COMMIT|ROLLBACK|END|"
    r"REPLACE|VALUES)\b", re.I)
_SQLITE_ONLY = re.compile(
    r"\.(function|aggregate|loadExtension|enableLoadExtension|backup|table|defaultSafeIntegers|unsafeMode|"
    r"safeIntegers|expand|columns|createSession|applyChangeset|setReadBigInts|interrupt)\s*\(")
_CONSTRUCT = re.compile(r"\bnew\s+(?:[A-Za-z_$][\w$]*\.)*(Database|DatabaseSync)\s*\(\s*")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _translator():
    spec = importlib.util.spec_from_file_location("_sky_sqlite_compat_node_check", ASSET_ROOT / "runtime" /
                                                  "sky_sqlite_compat.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _mask_comments(text):
    """Comments become spaces (offsets kept); strings stay, so specifiers and SQL remain readable."""
    return _TRIVIA.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith(("//", "/*")) else m[0], text)


def _string_at(text, at):
    """(value, dynamic) of a JS string literal starting at text[at], or (None, False) if there is none."""
    if at >= len(text) or text[at] not in "'\"`":
        return None, False
    quote, value, i = text[at], [], at + 1
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            following = text[i + 1]
            if following == "x" and i + 3 < len(text):
                value.append(chr(int(text[i + 2:i + 4], 16)))
                i += 4
                continue
            if following == "u" and i + 5 < len(text) and text[i + 2] != "{":
                value.append(chr(int(text[i + 2:i + 6], 16)))
                i += 6
                continue
            if following == "\n":
                i += 2
                continue
            value.append(_ESCAPES.get(following, following))
            i += 2
            continue
        if quote == "`" and text.startswith("${", i):
            return None, True
        if char == quote:
            return "".join(value), False
        if char == "\n" and quote != "`":
            return None, False
        value.append(char)
        i += 1
    return None, False


def _line(text, offset):
    return text.count("\n", 0, offset) + 1


def _files(root):
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if not path.is_file() or path.is_symlink() or any(part in EXCLUDED for part in relative.parts[:-1]):
            continue
        if path.suffix in _SOURCES | _TYPESCRIPT:
            yield path, relative.as_posix()


def analyse(project, *, identifiers=()):
    """Read-only. {"applicable", "problems", "review", "imports", "statements", "modules"}."""
    project = Path(project)
    translator = _translator()
    problems, review, imports, statements, sites, used = [], [], [], 0, set(), set()
    known = {name.lower() for name in identifiers}
    for path, name in _files(project):
        text = path.read_text(encoding="utf-8", errors="replace")
        masked = _mask_comments(text)
        found = []
        for match in _IMPORTS.finditer(masked):
            groups = match.groups()
            specifier = next(groups[i + 1] for i in (0, 2, 4) if groups[i] is not None)
            start = next(match.start(i + 2) for i in (0, 2, 4) if groups[i] is not None)
            if specifier in ENTRIES:
                found.append((specifier, start, len(specifier)))
            elif specifier in _REFUSED:
                problems.append(f"{name}:{_line(text, start)}: {specifier} is not converted; only better-sqlite3, "
                                "node:sqlite and sqlite3 are")
        if not found:
            continue
        if path.suffix in _TYPESCRIPT:
            problems.append(f"{name}: TypeScript sources are not converted")
            continue
        used |= {specifier for specifier, _, _ in found}
        imports.append((path, name, text, found))
        for match in _SQLITE_ONLY.finditer(masked):
            if match.group(1) == "serialize":
                continue
            problems.append(f"{name}:{_line(text, match.start())}: .{match.group(1)}() is a SQLite-only API")
        if "better-sqlite3" in {s for s, _, _ in found} or "node:sqlite" in {s for s, _, _ in found}:
            for match in re.finditer(r"\.serialize\s*\(\s*\)", masked):
                problems.append(f"{name}:{_line(text, match.start())}: .serialize() is a SQLite-only API")
        if re.search(r"""['"`]:memory:['"`]""", masked) or re.search(r"\breadonly\s*:\s*true|\breadOnly\s*:\s*true",
                                                                     masked):
            problems.append(f"{name}: in-memory or read-only SQLite databases have no PostgreSQL equivalent")
        for match in _CONSTRUCT.finditer(masked):
            value, dynamic = _string_at(masked, match.end())
            argument = value if value is not None else masked[match.end():match.end() + 80].split(")")[0].split(",")[0]
            sites.add(argument.strip())
        for match in _SQL_CALL.finditer(masked):
            sql, dynamic = _string_at(masked, match.end())
            line = _line(text, match.start())
            if sql is None:
                if dynamic:
                    review.append(f"{name}:{line}: dynamic SQL is translated at run time only")
                continue
            if match.group(1) == "pragma":
                sql = "PRAGMA " + sql
            elif not _SQL_START.match(sql):
                continue
            statements += 1
            try:
                if match.group(1) == "exec":
                    translator.translate_script(sql, placeholders="dollar")
                else:
                    translator.translate(sql, placeholders="dollar")
            except translator.NotSupportedError as error:
                problems.append(f"{name}:{line}: {error}")
                continue
            quoted = {item.lower() for item in re.findall(r'"((?:[^"]|"")*)"', re.sub(r"'(?:[^']|'')*'", " ", sql))}
            unknown = sorted(quoted - known) if identifiers else []
            if unknown:
                problems.append(f"{name}:{line}: double-quoted {unknown[0]!r} is not a known table or column "
                                "(SQLite reads it as a string; PostgreSQL as a name)")
    if not imports:
        return {"applicable": False, "problems": sorted(set(problems)), "review": [], "imports": 0, "statements": 0,
                "modules": []}
    if len(sites) > 1:
        problems.append("several different SQLite databases are opened; they cannot share one PostgreSQL database")
    package = project / "package.json"
    if not package.is_file() or package.is_symlink():
        problems.append("package.json is required to add the pg dependency")
    for file_name in [CORE, *(entry for entry, _ in ENTRIES.values())]:
        if (project / file_name).exists():
            problems.append(f"{file_name} already exists in the project")
    return {"applicable": True, "problems": sorted(set(problems)), "review": sorted(set(review)),
            "imports": sum(len(found) for *_, found in imports), "statements": statements, "modules": sorted(used),
            "_files": imports}


def _primary_keys(schema):
    keys = {}
    for table, columns in (schema or {}).items():
        primary = [column for column in columns if column.get("primary_key")]
        if len(primary) == 1 and str(primary[0].get("type", "")).upper() in ("INTEGER", "INT"):
            keys[table] = primary[0]["name"]
    return keys


def convert_node_sqlite_application(work, schema):
    """Convert the working copy in place, or change nothing and report why not."""
    work = Path(work)
    identifiers = set(schema or {}) | {column["name"] for columns in (schema or {}).values() for column in columns}
    report = analyse(work, identifiers=identifiers)
    if not report["applicable"]:
        if report["problems"]:
            return {"converted": False, "reason": "unsupported_sqlite_usage", "problems": report["problems"],
                    "review": []}
        return {"converted": False, "reason": "no_node_sqlite_usage"}
    if report["problems"]:
        return {"converted": False, "reason": "unsupported_sqlite_usage", "problems": report["problems"],
                "review": report["review"]}
    package_path = work / "package.json"
    package = json.loads(package_path.read_text(encoding="utf-8"))
    dependencies = package.setdefault("dependencies", {})
    if "pg" not in dependencies:
        dependencies["pg"] = PG_DEPENDENCY
        package_path.write_text(json.dumps(package, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    core = (ASSET_ROOT / "runtime" / CORE).read_text(encoding="utf-8").replace(
        "const PRIMARY_KEYS = {};", f"const PRIMARY_KEYS = {json.dumps(_primary_keys(schema), sort_keys=True)};", 1)
    (work / CORE).write_text(core, encoding="utf-8")
    entries = sorted({ENTRIES[specifier][0] for specifier in report["modules"]})
    for specifier in report["modules"]:
        entry, body = ENTRIES[specifier]
        (work / entry).write_text("'use strict';\n" + body, encoding="utf-8")
    changed = []
    for path, name, text, found in report["_files"]:
        for specifier, start, length in sorted(found, key=lambda item: item[1], reverse=True):
            relative = os.path.relpath(work / ENTRIES[specifier][0], path.parent).replace(os.sep, "/")
            relative = relative if relative.startswith(".") else "./" + relative
            text = text[:start] + relative + text[start + length:]
        path.write_text(text, encoding="utf-8")
        changed.append(name)
    return {"converted": True, "modules": sorted(changed), "drivers": report["modules"],
            "statements_checked": report["statements"], "compat_files": [CORE, *entries],
            "dependency_file": "package.json", "dependency_lock_required": (work / "package-lock.json").exists(),
            "review": report["review"],
            "semantics": ["queries block the event loop for a PostgreSQL round trip (the drivers were synchronous)",
                          "LIKE is case-insensitive (ILIKE)", "datetime('now') and CURRENT_* are UTC text",
                          "INSERT OR IGNORE becomes ON CONFLICT DO NOTHING",
                          "integer parameters compared with TEXT columns fail instead of coercing"]}
