"""Bounded SQL migration bundle for the opt-in PostgreSQL data path."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from assets import ASSET_ROOT


MIGRATION_NAME = re.compile(r'([0-9]{4})_[a-z0-9_]+\.sql')
# Words that are rejected anywhere in SQL code (outside literals/comments).
_CONTROL_WORDS = frozenset({'BEGIN', 'COMMIT', 'ROLLBACK', 'SAVEPOINT', 'RELEASE'})
# PostgreSQL synonyms that are only transaction control as a statement's first
# word: END = COMMIT, ABORT = ROLLBACK (END also closes CASE expressions).
_CONTROL_LEADING = frozenset({'END', 'ABORT', 'START'})
# PostgreSQL concatenates string segments separated by whitespace that contains a
# newline (scan.l quotecontinue); an E'' string keeps escape mode in later segments.
_CONTINUE = re.compile(r"(?:[ \t\f]|--[^\n\r]*)*[\n\r](?:[ \t\n\r\f]+|--[^\n\r]*[\n\r])*'")
_DOLLAR_TAG = re.compile(r'\$(?:[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*)?\$')
MAX_FILES = 32
MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
RDS_CA_SHA256 = 'fe45bbebf92ad3e27a583bbb2ddd1553c521ed4d49af5514dc0a40372ea5395c'


def _word_start(char: str) -> bool:
    return char == '_' or 'A' <= char <= 'Z' or 'a' <= char <= 'z' or ord(char) >= 0x80


def _word_part(char: str) -> bool:
    return _word_start(char) or char == '$' or '0' <= char <= '9'


def transaction_control(sql: str) -> str | None:
    """Return why SQL would escape the runner's per-file transaction, else None.

    Mirrors PostgreSQL's lexer with standard_conforming_strings=on (the runner
    pins it): string, escape-string, dollar-quoted, quoted-identifier and comment
    contents are data, not commands. Anything the scanner cannot close fails.
    The same rules live in postgres-migrator.js; shared cases keep them equal.
    """
    if "\v" in sql:
        return "vertical tab is not supported"  # whitespace rules differ across PostgreSQL versions
    i, n = 0, len(sql)
    statement: list[str] = []
    while i < n:
        char = sql[i]
        if char == ';':
            statement = []
            i += 1
        elif sql.startswith('--', i):
            while i < n and sql[i] not in '\r\n':
                i += 1
        elif sql.startswith('/*', i):
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    return 'unterminated comment'
                if sql.startswith('/*', i):
                    depth, i = depth + 1, i + 2
                elif sql.startswith('*/', i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
        elif char in '\'"':
            i += 1
            while True:
                if i >= n:
                    return 'unterminated quoted text'
                if sql[i] == char:
                    if i + 1 < n and sql[i + 1] == char:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
        elif char == '$' and (tag := _DOLLAR_TAG.match(sql, i)):
            end = sql.find(tag.group(), tag.end())
            if end < 0:
                return 'unterminated dollar quote'
            i = end + len(tag.group())
        elif '0' <= char <= '9':
            while i < n and (_word_part(sql[i]) or sql[i] == '.'):
                i += 1
        elif _word_start(char):
            start = i
            while i < n and _word_part(sql[i]):
                i += 1
            word = sql[start:i]
            # PostgreSQL folds only ASCII letters; never let Unicode case maps form a keyword.
            word = word.upper() if word.isascii() else word
            if word == 'E' and i < n and sql[i] == "'":
                i += 1
                while True:
                    if i >= n:
                        return 'unterminated quoted text'
                    if sql[i] == '\\':
                        i += 2
                    elif sql[i] == "'" and i + 1 < n and sql[i + 1] == "'":
                        i += 2
                    elif sql[i] == "'":
                        i += 1
                        more = _CONTINUE.match(sql, i)
                        if more is None:
                            break
                        i = more.end()  # next segment, still in escape mode
                    else:
                        i += 1
                continue
            statement.append(word)
            if word in _CONTROL_WORDS:
                return 'transaction control: ' + word
            if len(statement) == 1 and word in _CONTROL_LEADING:
                return 'transaction control: ' + word
            if statement[:2] == ['PREPARE', 'TRANSACTION']:
                return 'transaction control: PREPARE TRANSACTION'
        else:
            i += 1
    return None


def trusted_rds_ca_bundle() -> Path:
    bundle = ASSET_ROOT / 'infra' / 'rds-global-bundle.pem'
    if hashlib.sha256(bundle.read_bytes()).hexdigest() != RDS_CA_SHA256:
        raise ValueError('RDS CA 번들 체크섬이 예상과 다릅니다.')
    return bundle


@dataclass(frozen=True)
class SqlMigration:
    name: str
    sha256: str


@dataclass(frozen=True)
class MigrationBundle:
    directory: Path
    migrations: tuple[SqlMigration, ...]
    digest: str

    def manifest(self) -> str:
        return json.dumps({'migrations': [{'name': item.name, 'sha256': item.sha256}
                                          for item in self.migrations]}, separators=(',', ':'))


def collect_sql_migrations(project: Path) -> MigrationBundle:
    """Accept ordered, immutable SQL files; execution owns each transaction."""
    directory = project / 'migrations'
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError('PostgreSQL 앱에는 migrations/ 디렉터리가 필요합니다.')
    paths = sorted(directory.iterdir())
    if not 1 <= len(paths) <= MAX_FILES:
        raise ValueError('SQL 마이그레이션 파일을 1–32개 지정하세요.')
    migrations = []
    total = 0
    versions = set()
    digest = hashlib.sha256()
    for path in paths:
        match = MIGRATION_NAME.fullmatch(path.name)
        if (not match or path.is_symlink() or not path.is_file()
                or match.group(1) in versions):
            raise ValueError('마이그레이션은 중복 없는 0001_name.sql 형식의 일반 파일이어야 합니다.')
        versions.add(match.group(1))
        size = path.stat().st_size
        total += size
        if not 1 <= size <= MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise ValueError('SQL 마이그레이션 파일 크기 제한을 초과했습니다.')
        data = path.read_bytes()
        if len(data) != size:
            raise ValueError('SQL 마이그레이션 파일이 검사 도중 변경됐습니다.')
        try:
            sql = data.decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError('SQL 마이그레이션은 UTF-8이어야 합니다.') from None
        if '\x00' in sql or not sql.strip() or transaction_control(sql):
            raise ValueError('빈 SQL·NUL·트랜잭션 제어문은 마이그레이션에 사용할 수 없습니다.')
        checksum = hashlib.sha256(data).hexdigest()
        digest.update(path.name.encode() + b'\0' + bytes.fromhex(checksum))
        migrations.append(SqlMigration(path.name, checksum))
    return MigrationBundle(directory, tuple(migrations), digest.hexdigest())


def stage_migrator_context(bundle: MigrationBundle, destination: Path, *, cloud_sql=False) -> Path:
    """Copy a checked bundle into a dedicated Docker build context without app source."""
    fresh = collect_sql_migrations(bundle.directory.parent)
    if fresh.digest != bundle.digest:
        raise ValueError('SQL 마이그레이션 파일이 계획 뒤 변경됐습니다.')
    if destination.exists():
        raise ValueError('마이그레이션 빌드 디렉터리는 새 경로여야 합니다.')
    destination.mkdir(mode=0o700, parents=True)
    source = ASSET_ROOT / 'infra'
    shutil.copyfile(source / 'postgres-migrator.Dockerfile', destination / 'Dockerfile')
    shutil.copyfile(source / 'postgres-migrator-package.json', destination / 'package.json')
    shutil.copyfile(source / 'postgres-migrator-package-lock.json', destination / 'package-lock.json')
    shutil.copyfile(source / 'postgres-migrator.js', destination / 'postgres-migrator.js')
    if cloud_sql:
        dockerfile = destination / 'Dockerfile'
        dockerfile.write_text('\n'.join(line for line in dockerfile.read_text().splitlines()
                                       if 'rds-global-bundle.pem' not in line) + '\n')
    else:
        shutil.copyfile(trusted_rds_ca_bundle(), destination / 'rds-global-bundle.pem')
    migration_dir = destination / 'migrations'
    migration_dir.mkdir(mode=0o700)
    for item in fresh.migrations:
        shutil.copyfile(fresh.directory / item.name, migration_dir / item.name)
    if collect_sql_migrations(destination).digest != bundle.digest:
        raise ValueError('SQL 마이그레이션 파일이 복사 도중 변경됐습니다.')
    (migration_dir / 'manifest.json').write_text(fresh.manifest(), encoding='utf-8')
    return destination
