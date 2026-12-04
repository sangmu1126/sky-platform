"""Deterministic conversion of Python apps that use the stdlib ``sqlite3`` module.

Instead of rewriting every query, the application keeps its sqlite3 code and
imports ``sky_sqlite_compat`` (assets/runtime) under the same name. That module
runs on psycopg against the bound PostgreSQL database and translates a bounded
SQLite dialect. This converter only accepts an application it can check:

- every ``import sqlite3`` / ``from sqlite3 import ...`` is rewritten in place
  (line numbers unchanged); nothing else in the application changes;
- every literal SQL string passed to execute/executemany/executescript is run
  through the same translator, so unsupported SQL is refused here with its file
  and line instead of failing in production;
- sqlite-only APIs (user functions, collations, authorizers, extensions,
  in-memory databases, detect_types, several database files) are refused;
- ORMs and other drivers that reach SQLite through URLs are refused.

Dynamic SQL (f-strings, string building) is translated at run time but cannot be
proven here; it is listed for review. Conversion never executes application code.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from pathlib import Path

from assets import ASSET_ROOT

COMPAT = "sky_sqlite_compat"
COMPAT_SOURCE = ASSET_ROOT / "runtime" / f"{COMPAT}.py"
REQUIREMENT = "psycopg[binary]>=3.2,<4"
EXCLUDED = {"node_modules", ".venv", "venv", "env", "vendor", "__pycache__", "tests", "test", ".git"}
_SQL_START = re.compile(
    r"\s*(?:--[^\n]*\n\s*)*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|WITH|PRAGMA|BEGIN|COMMIT|ROLLBACK|END|"
    r"REPLACE|VALUES)\b", re.I)
_SQLITE_ONLY = {
    "create_function", "create_aggregate", "create_window_function", "create_collation", "set_authorizer",
    "set_progress_handler", "set_trace_callback", "enable_load_extension", "load_extension", "iterdump",
    "blobopen", "serialize", "deserialize", "setlimit", "getlimit", "total_changes", "text_factory", "interrupt",
}
_MODULE_NAMES = {
    "connect", "Row", "Connection", "Cursor", "Error", "Warning", "DatabaseError", "IntegrityError",
    "OperationalError", "ProgrammingError", "InterfaceError", "DataError", "InternalError", "NotSupportedError",
    "paramstyle", "apilevel", "threadsafety", "sqlite_version", "version",
}
_OTHER_DRIVERS = re.compile(
    r"^\s*(?:import|from)\s+(aiosqlite|sqlalchemy|sqlmodel|peewee|django|pony|tortoise|databases|apsw)\b", re.M)


def _translator():
    spec = importlib.util.spec_from_file_location("_sky_sqlite_compat_check", COMPAT_SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _files(root):
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if path.is_symlink() or any(part in EXCLUDED for part in relative.parts[:-1]):
            continue
        yield path, relative.as_posix()


class _Module:
    def __init__(self, path, name, text, tree):
        self.path, self.name, self.text, self.tree = path, name, text, tree
        self.aliases, self.imported = set(), {}  # module aliases; from-imported local -> attribute
        self.constants = {}  # NAME = "literal" anywhere in the module (single assignment only)
        counts = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                counts[node.targets[0].id] = counts.get(node.targets[0].id, 0) + 1
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.constants[node.targets[0].id] = node.value.value
        self.constants = {key: value for key, value in self.constants.items() if counts[key] == 1}


def analyse(project, *, identifiers=()):
    """Read-only. {"applicable", "problems", "review", "imports", "statements", "connect_sites"}."""
    project = Path(project)
    translator = _translator()
    problems, review, imports, statements, sites, modules = [], [], [], 0, set(), []
    known = {name.lower() for name in identifiers}
    for path, name in _files(project):
        text = path.read_text(encoding="utf-8-sig")
        try:
            tree = ast.parse(text, filename=name)
        except SyntaxError as error:
            if "sqlite3" in text:
                problems.append(f"{name}:{error.lineno}: cannot parse a file that mentions sqlite3")
            continue
        module = _Module(path, name, text, tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "sqlite3":
                        module.aliases.add(alias.asname or "sqlite3")
                        imports.append((module, node))
                    elif alias.name.startswith("sqlite3."):
                        problems.append(f"{name}:{node.lineno}: import of {alias.name} is not supported")
            elif isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "sqlite3":
                if node.module != "sqlite3" or node.level:
                    problems.append(f"{name}:{node.lineno}: import from {node.module} is not supported")
                    continue
                for alias in node.names:
                    if alias.name == "*" or alias.name not in _MODULE_NAMES:
                        problems.append(f"{name}:{node.lineno}: sqlite3.{alias.name} is not available on PostgreSQL")
                    module.imported[alias.asname or alias.name] = alias.name
                imports.append((module, node))
        if module.aliases or module.imported:
            modules.append(module)
    if not imports:
        return {"applicable": False, "problems": [], "review": [], "imports": 0, "statements": 0, "connect_sites": 0}
    for path, name in _files(project):
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        if _OTHER_DRIVERS.search(text) and re.search(r"sqlite", text, re.I):
            problems.append(f"{name}: an ORM or async driver reaches SQLite; only the sqlite3 module is converted")
    if (project / f"{COMPAT}.py").exists():
        problems.append(f"{COMPAT}.py already exists in the project")
    for module in modules:
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) and node.value.id in module.aliases and \
                        node.attr not in _MODULE_NAMES:
                    problems.append(f"{module.name}:{node.lineno}: sqlite3.{node.attr} is not available on PostgreSQL")
                elif node.attr in _SQLITE_ONLY:
                    problems.append(f"{module.name}:{node.lineno}: .{node.attr} is a SQLite-only API")
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            is_connect = (
                isinstance(function, ast.Attribute) and function.attr == "connect"
                and isinstance(function.value, ast.Name) and function.value.id in module.aliases
            ) or (isinstance(function, ast.Name) and module.imported.get(function.id) == "connect")
            if is_connect:
                problems += _connect_problems(module, node)
                target = node.args[0] if node.args else next(
                    (k.value for k in node.keywords if k.arg == "database"), None)
                sites.add(ast.get_source_segment(module.text, target) if target is not None else "")
            elif isinstance(function, ast.Attribute) and function.attr in ("execute", "executemany", "executescript"):
                if not node.args:
                    continue
                sql, dynamic = _literal(module, node.args[0])
                if sql is None:
                    if dynamic:
                        review.append(f"{module.name}:{node.lineno}: dynamic SQL is translated at run time only")
                    continue
                if not _SQL_START.match(sql):
                    continue
                statements += 1
                try:
                    if function.attr == "executescript":
                        translator.translate_script(sql)
                    else:
                        translator.translate(sql)
                except translator.NotSupportedError as error:
                    problems.append(f"{module.name}:{node.lineno}: {error}")
                    continue
                known |= _created_names(sql)
                quoted = {match.lower() for match in re.findall(r'"((?:[^"]|"")*)"', _strip_strings(sql))}
                unknown = sorted(name for name in quoted - known if identifiers)
                if unknown:
                    problems.append(f"{module.name}:{node.lineno}: double-quoted {unknown[0]!r} is not a known "
                                    "table or column (SQLite reads it as a string; PostgreSQL as a name)")
    if len(sites) > 1:
        problems.append("several different SQLite databases are opened; they cannot share one PostgreSQL database")
    return {"applicable": True, "problems": sorted(set(problems)), "review": sorted(set(review)),
            "imports": len(imports), "statements": statements, "connect_sites": len(sites)}


def _connect_problems(module, node):
    problems = []
    where = f"{module.name}:{node.lineno}"
    for keyword in node.keywords:
        if keyword.arg == "detect_types" and not (isinstance(keyword.value, ast.Constant) and keyword.value.value == 0):
            problems.append(f"{where}: detect_types converters are not supported")
        elif keyword.arg == "factory":
            problems.append(f"{where}: connection factories are not supported")
        elif keyword.arg is None:
            problems.append(f"{where}: **kwargs to connect() cannot be checked")
    target = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "database"), None)
    if isinstance(target, ast.Constant) and isinstance(target.value, str) and (
            target.value == ":memory:" or "mode=memory" in target.value or target.value == ""):
        problems.append(f"{where}: an in-memory SQLite database has no PostgreSQL equivalent")
    return problems


def _literal(module, node):
    """(sql, dynamic): a statically known string, or None with whether it is built at run time."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, False
    if isinstance(node, ast.Name) and node.id in module.constants:
        return module.constants[node.id], False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _literal(module, node.left), _literal(module, node.right)
        if left[0] is not None and right[0] is not None:
            return left[0] + right[0], False
    return None, True


def _strip_strings(sql):
    return re.sub(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/", " ", sql, flags=re.S)


def _created_names(sql):
    """Tables and columns an application itself creates are known identifiers too."""
    names = set()
    body = _strip_strings(sql)
    for match in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\"?)([\w ]+?)\1\s*\((.*?)\)\s*(?:;|$)",
                             body, re.I | re.S):
        names.add(match.group(2).lower())
        for column in re.split(r",(?![^(]*\))", match.group(3)):
            first = column.strip().split()
            if first:
                names.add(first[0].strip('"').lower())
    return names


def _rewrite(module, nodes):
    lines = module.text.splitlines(keepends=True)
    for node in sorted(nodes, key=lambda n: (n.lineno, n.col_offset), reverse=True):
        if node.lineno != node.end_lineno:
            raise ValueError(f"{module.name}:{node.lineno}: multi-line sqlite3 import; put it on one line")
        if isinstance(node, ast.ImportFrom):
            names = ", ".join(a.name + (f" as {a.asname}" if a.asname else "") for a in node.names)
            replacement = f"from {COMPAT} import {names}"
        else:
            parts = []
            for alias in node.names:
                if alias.name == "sqlite3":
                    parts.append(f"import {COMPAT} as {alias.asname or 'sqlite3'}")
                else:
                    parts.append("import " + alias.name + (f" as {alias.asname}" if alias.asname else ""))
            replacement = "; ".join(parts)  # one line: every later line number stays the same
        line = lines[node.lineno - 1]
        raw = line.encode("utf-8")
        start = len(raw[:node.col_offset].decode("utf-8"))
        end = len(raw[:node.end_col_offset].decode("utf-8"))
        lines[node.lineno - 1] = line[:start] + replacement + line[end:]
    module.path.write_text("".join(lines), encoding="utf-8")


def _primary_keys(schema):
    keys = {}
    for table, columns in (schema or {}).items():
        primary = [column for column in columns if column.get("primary_key")]
        if len(primary) == 1 and str(primary[0].get("type", "")).upper() in ("INTEGER", "INT"):
            keys[table] = primary[0]["name"]
    return keys


def _dependency_problem(project):
    requirements = project / "requirements.txt"
    if requirements.is_symlink():
        return "requirements.txt is a symbolic link"
    if not requirements.exists() and any(
            (project / name).exists() for name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg")):
        return "add psycopg to the project's own dependency file; only requirements.txt is updated"
    return None


def _requirements(project):
    requirements = project / "requirements.txt"
    if requirements.is_file():
        text = requirements.read_text(encoding="utf-8")
        if not re.search(r"^\s*psycopg(\[[^\]]*\])?\s*(?:[<>=!~]|$)", text, re.M):
            requirements.write_text(text + ("" if text.endswith("\n") or not text else "\n") + REQUIREMENT + "\n",
                                    encoding="utf-8")
        return "requirements.txt"
    requirements.write_text(REQUIREMENT + "\n", encoding="utf-8")
    return "requirements.txt"


def convert_python_sqlite_application(work, schema):
    """Convert the working copy in place, or change nothing and report why not."""
    work = Path(work)
    identifiers = set(schema or {}) | {column["name"] for columns in (schema or {}).values() for column in columns}
    report = analyse(work, identifiers=identifiers)
    if not report["applicable"]:
        return {"converted": False, "reason": "no_python_sqlite3_usage"}
    dependency = _dependency_problem(work)
    if report["problems"] or dependency:
        return {"converted": False, "reason": "unsupported_sqlite_usage",
                "problems": report["problems"] + ([dependency] if dependency else []), "review": report["review"]}
    modules = {}
    for path, name in _files(work):
        text = path.read_text(encoding="utf-8-sig")
        try:
            tree = ast.parse(text, filename=name)
        except SyntaxError:
            continue
        nodes = [node for node in ast.walk(tree)
                 if (isinstance(node, ast.Import) and any(a.name == "sqlite3" for a in node.names))
                 or (isinstance(node, ast.ImportFrom) and node.module == "sqlite3" and not node.level)]
        if nodes:
            modules[name] = (_Module(path, name, text, tree), nodes)
    for line in (f"{n}:{node.lineno}" for n, (_, nodes) in modules.items() for node in nodes
                 if node.lineno != node.end_lineno):
        return {"converted": False, "reason": "unsupported_sqlite_usage",
                "problems": [f"{line}: multi-line sqlite3 import; put it on one line"], "review": report["review"]}
    dependency = _requirements(work)
    compat = COMPAT_SOURCE.read_text(encoding="utf-8").replace(
        "PRIMARY_KEYS: dict[str, str] = {}", f"PRIMARY_KEYS: dict[str, str] = {_primary_keys(schema)!r}", 1)
    # Next to every converted module (its directory is sys.path[0] when run as a script) and at the root.
    directories = {Path(".")} | {Path(name).parent for name in modules}
    for directory in sorted(directories):
        target = work / directory / f"{COMPAT}.py"
        if target.exists():
            raise ValueError(f"{target.relative_to(work)} already exists")
        target.write_text(compat, encoding="utf-8")
    for module, nodes in modules.values():
        _rewrite(module, nodes)
    return {"converted": True, "modules": sorted(modules), "statements_checked": report["statements"],
            "compat_files": sorted((directory / f"{COMPAT}.py").as_posix() for directory in directories),
            "dependency_file": dependency, "review": report["review"],
            "semantics": ["LIKE is case-insensitive (ILIKE)", "datetime('now') and CURRENT_* are UTC text",
                          "INSERT OR IGNORE becomes ON CONFLICT DO NOTHING",
                          "integer parameters compared with TEXT columns fail instead of coercing"]}
