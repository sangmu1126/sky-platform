'use strict';
// Node SQLite compatibility module without a database: configuration refusals and API guards.
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const MODULE = path.join(__dirname, '..', '..', 'src', 'assets', 'runtime', 'sky-sqlite-compat.cjs');
const compat = require(MODULE);

function attempt(env, code) {
  const started = Date.now();
  const run = spawnSync(process.execPath, ['-e', `const c = require(${JSON.stringify(MODULE)}); ${code}`],
    { env: { PATH: process.env.PATH, ...env }, encoding: 'utf8', timeout: 30000 });
  return { stderr: run.stderr, seconds: (Date.now() - started) / 1000, status: run.status };
}

test('configuration and driver failures answer at once instead of blocking for the timeout', () => {
  const base = { PGHOST: 'db.example.internal', PGUSER: 'app', PGPASSWORD: 'x', PGDATABASE: 'app' };
  for (const [env, message] of [
    [{ ...base, PGSSLMODE: 'require', PGSSLROOTCERT: '/ca.pem' }, 'Verified PostgreSQL TLS required'],
    [{ ...base, PGSSLMODE: 'disable' }, 'Verified PostgreSQL TLS required'],  // disable only on loopback
    [{ ...base }, 'PGSSLROOTCERT required'],
    [{ PGHOST: 'db' }, 'PostgreSQL configuration incomplete'],
    [{ ...base, PGSSLROOTCERT: MODULE }, "Cannot find module 'pg'"],  // pg is not installed beside it here
  ]) {
    const result = attempt(env, "new c.DatabaseSync('data/app.db')");
    assert.notStrictEqual(result.status, 0);
    assert.match(result.stderr, new RegExp(message));
    assert.ok(result.seconds < 10, `answered after ${result.seconds}s`);
  }
});

test('SQLite-only APIs and databases are refused, never emulated', () => {
  for (const name of ['function', 'aggregate', 'loadExtension', 'backup', 'serialize', 'table']) {
    assert.throws(() => compat.Database.prototype[name].call({}), /SQLite-only API/);
  }
  assert.throws(() => new compat.Database(':memory:'), /in-memory/);
  assert.throws(() => new compat.DatabaseSync(':memory:'), /in-memory/);
  assert.throws(() => compat.translate('INSERT OR REPLACE INTO t VALUES (1)'), compat.NotSupportedError);
});

test('placeholders bind positionally and by name, with sqlite-style prefixes', () => {
  const t = compat.translate('SELECT * FROM t WHERE a = :a OR b = @b OR c = :a', { primaryKeys: {} });
  assert.strictEqual(t.sql, 'SELECT * FROM t WHERE a = $1 OR b = $2 OR c = $1');
  assert.deepStrictEqual(t.names, ['a', 'b']);
  assert.strictEqual(compat.translate("INSERT INTO users(name) VALUES (?)", { primaryKeys: { users: 'id' } }).sql,
    'INSERT INTO users(name) VALUES ($1) RETURNING "id"');
});
