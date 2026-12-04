// node:sqlite application; the conversion contract runs it on SQLite and converted on PostgreSQL.
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync(path.join(__dirname, 'data', 'notes.db'));
db.exec(`CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
           body TEXT, stars INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS tags (note_id INTEGER NOT NULL, tag TEXT NOT NULL);
         PRAGMA foreign_keys = ON;`);
const out = {};
out.new_id = Number(db.prepare('INSERT INTO notes (title, body, stars) VALUES (?, ?, ?)').run('Hello', '50% done', 3)
  .lastInsertRowid);
const named = db.prepare('INSERT INTO notes (title, body, stars) VALUES (:title, :body, :stars)');
db.exec('BEGIN');
named.run({ title: 'about b', body: null, stars: 1 });
named.run({ title: 'Big', body: 'x', stars: 5 });
db.exec('COMMIT');
db.prepare("INSERT INTO tags VALUES (?, 'fresh')").run(out.new_id);
try {
  db.prepare('INSERT INTO notes (id, title, stars) VALUES (?, ?, ?)').run(out.new_id, 'dup', 0);
} catch (error) {
  out.duplicate = [error.code, error.errcode];
}
db.prepare('INSERT OR IGNORE INTO notes (id, title, stars) VALUES (?, ?, ?)').run(out.new_id, 'dup', 0);
out.search = db.prepare("SELECT id, title, IFNULL(body, '-') AS body FROM notes WHERE title LIKE ? ORDER BY id").all('%b%');
const row = db.prepare('SELECT count(*) AS n, sum(stars) AS total FROM notes').get();
out.count = [row.n, row.total];
out.top = db.prepare('SELECT title, stars FROM notes WHERE stars >= ? ORDER BY stars DESC, id LIMIT 2').all(3);
out.updated = db.prepare('UPDATE notes SET stars = stars + 1 WHERE stars < ?').run(3).changes;
out.missing = db.prepare('SELECT * FROM notes WHERE id = ?').get(999) ?? null;
out.joined = db.prepare("SELECT n.title || ':' || t.tag AS j FROM notes n JOIN tags t ON t.note_id = n.id").get().j;
db.close();
console.log(JSON.stringify(out));
