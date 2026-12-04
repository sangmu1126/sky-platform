'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const NAME = /^[0-9]{4}_[a-z0-9_]+\.sql$/;
const CHECKSUM = /^[a-f0-9]{64}$/;
const CONTROL_WORDS = new Set(['BEGIN', 'COMMIT', 'ROLLBACK', 'SAVEPOINT', 'RELEASE']);
// END = COMMIT and ABORT = ROLLBACK, but only as a statement's first word.
const CONTROL_LEADING = new Set(['END', 'ABORT', 'START']);
// PostgreSQL concatenates string segments separated by whitespace containing a newline
// (scan.l quotecontinue); an E'' string keeps escape mode in later segments.
const CONTINUE = /(?:[ \t\f]|--[^\n\r]*)*[\n\r](?:[ \t\n\r\f]+|--[^\n\r]*[\n\r])*'/y;
const DOLLAR_TAG = /\$(?:[A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/y;

function wordStart(c) {
  return c === '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c.charCodeAt(0) >= 0x80;
}

function wordPart(c) {
  return wordStart(c) || c === '$' || (c >= '0' && c <= '9');
}

// Same rules as transaction_control() in adapters/database/migrations.py.
// Literal, comment and quoted-identifier contents are data; unclosed input fails.
function transactionControl(sql) {
  if (sql.includes('\v')) return 'vertical tab is not supported';
  let i = 0;
  const n = sql.length;
  let statement = [];
  while (i < n) {
    const c = sql[i];
    if (c === ';') {
      statement = [];
      i += 1;
    } else if (sql.startsWith('--', i)) {
      while (i < n && sql[i] !== '\r' && sql[i] !== '\n') i += 1;
    } else if (sql.startsWith('/*', i)) {
      let depth = 1;
      i += 2;
      while (depth) {
        if (i >= n) return 'unterminated comment';
        if (sql.startsWith('/*', i)) { depth += 1; i += 2; }
        else if (sql.startsWith('*/', i)) { depth -= 1; i += 2; }
        else i += 1;
      }
    } else if (c === "'" || c === '"') {
      i += 1;
      for (;;) {
        if (i >= n) return 'unterminated quoted text';
        if (sql[i] === c) {
          if (i + 1 < n && sql[i + 1] === c) { i += 2; continue; }
          i += 1;
          break;
        }
        i += 1;
      }
    } else if (c === '$' && (DOLLAR_TAG.lastIndex = i, DOLLAR_TAG.test(sql))) {
      const tag = sql.slice(i, DOLLAR_TAG.lastIndex);
      const end = sql.indexOf(tag, DOLLAR_TAG.lastIndex);
      if (end < 0) return 'unterminated dollar quote';
      i = end + tag.length;
    } else if (c >= '0' && c <= '9') {
      while (i < n && (wordPart(sql[i]) || sql[i] === '.')) i += 1;
    } else if (wordStart(c)) {
      const start = i;
      while (i < n && wordPart(sql[i])) i += 1;
      const raw = sql.slice(start, i);
      const word = /^[\x00-\x7f]*$/.test(raw) ? raw.toUpperCase() : raw;
      if (word === 'E' && i < n && sql[i] === "'") {
        i += 1;
        for (;;) {
          if (i >= n) return 'unterminated quoted text';
          if (sql[i] === '\\') i += 2;
          else if (sql[i] === "'" && i + 1 < n && sql[i + 1] === "'") i += 2;
          else if (sql[i] === "'") {
            i += 1;
            CONTINUE.lastIndex = i;
            if (!CONTINUE.test(sql)) break;
            i = CONTINUE.lastIndex;  // next segment, still in escape mode
          }
          else i += 1;
        }
        continue;
      }
      statement.push(word);
      if (CONTROL_WORDS.has(word)) return 'transaction control: ' + word;
      if (statement.length === 1 && CONTROL_LEADING.has(word)) return 'transaction control: ' + word;
      if (statement[0] === 'PREPARE' && statement[1] === 'TRANSACTION') {
        return 'transaction control: PREPARE TRANSACTION';
      }
    } else {
      i += 1;
    }
  }
  return null;
}

async function applyMigrations(client, entries, directory) {
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 32) {
    throw new Error('Expected 1–32 SQL migrations');
  }
  const names = new Set();
  const versions = new Set();
  let applied = 0;
  for (const entry of entries) {
    if (!entry || !NAME.test(entry.name) || !CHECKSUM.test(entry.sha256)
        || names.has(entry.name) || versions.has(entry.name.slice(0, 4))) {
      throw new Error('Invalid or duplicate SQL migration');
    }
    names.add(entry.name);
    versions.add(entry.name.slice(0, 4));
  }
  if (entries.map(item => item.name).join('\0')
      !== [...entries].sort((a, b) => a.name.localeCompare(b.name)).map(item => item.name).join('\0')) {
    throw new Error('SQL migrations must be ordered');
  }

  for (const entry of entries) {
    const filename = path.join(directory, entry.name);
    const content = fs.readFileSync(filename);
    if (content.length < 1 || content.length > 65536 || content.includes(0)) {
      throw new Error('Invalid SQL migration content');
    }
    const checksum = crypto.createHash('sha256').update(content).digest('hex');
    if (checksum !== entry.sha256 || transactionControl(content.toString('utf8'))) {
      throw new Error('SQL migration changed or contains transaction control');
    }
    await client.query('BEGIN');
    let migrated = false;
    try {
      // The lexical guard assumes standard strings; an earlier file must not change that.
      await client.query('SET LOCAL standard_conforming_strings = on');
      await client.query("SELECT pg_advisory_xact_lock(hashtext('sky_schema_migrations'))");
      await client.query('CREATE TABLE IF NOT EXISTS sky_schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())');
      const previous = await client.query('SELECT sha256 FROM sky_schema_migrations WHERE name = $1', [entry.name]);
      if (previous.rows.length === 0) {
        await client.query(content.toString('utf8'));
        await client.query('INSERT INTO sky_schema_migrations (name, sha256) VALUES ($1, $2)',
          [entry.name, checksum]);
        migrated = true;
      } else if (previous.rows.length !== 1 || previous.rows[0].sha256 !== checksum) {
        throw new Error(`SQL migration checksum drift: ${entry.name}`);
      }
      await client.query('COMMIT');
      if (migrated) applied += 1;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  }
  return applied;
}

if (require.main === module) {
  const {Client} = require('pg');
  const directory = '/app/migrations';
  const manifest = JSON.parse(fs.readFileSync(path.join(directory, 'manifest.json'), 'utf8'));
  const client = new Client({connectionTimeoutMillis: 10000});
  (async () => {
    await client.connect();
    try {
      const applied = await applyMigrations(client, manifest.migrations, directory);
      process.stdout.write(JSON.stringify({applied}) + '\n');
    } finally {
      await client.end();
    }
  })().catch(error => {
    process.stderr.write(error.message + '\n');
    process.exitCode = 1;
  });
}

module.exports = {applyMigrations, transactionControl};
