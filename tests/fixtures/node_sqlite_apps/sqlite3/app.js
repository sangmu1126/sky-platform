// sqlite3 (callback API) application with the same logic as ../node-sqlite/app.js.
const path = require('node:path');
const sqlite3 = require('sqlite3').verbose();

const db = new sqlite3.Database(path.join(__dirname, 'data', 'notes.db'));
const out = {};
db.serialize(() => {
  db.exec(`CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
             body TEXT, stars INTEGER NOT NULL);
           CREATE TABLE IF NOT EXISTS tags (note_id INTEGER NOT NULL, tag TEXT NOT NULL);`);
  db.run('INSERT INTO notes (title, body, stars) VALUES (?, ?, ?)', ['Hello', '50% done', 3], function inserted(error) {
    if (error) throw error;
    out.new_id = this.lastID;
    db.serialize(() => {
      const named = db.prepare('INSERT INTO notes (title, body, stars) VALUES ($title, $body, $stars)');
      named.run({ $title: 'about b', $body: null, $stars: 1 });
      named.run({ $title: 'Big', $body: 'x', $stars: 5 });
      named.finalize();
      db.run("INSERT INTO tags VALUES (?, 'fresh')", out.new_id);
      db.run('INSERT INTO notes (id, title, stars) VALUES (?, ?, ?)', out.new_id, 'dup', 0, failure => {
        out.duplicate = ['ERR_SQLITE_ERROR', failure && failure.code === 'SQLITE_CONSTRAINT' ? 1555 : null];
      });
      db.run('INSERT OR IGNORE INTO notes (id, title, stars) VALUES (?, ?, ?)', out.new_id, 'dup', 0);
      db.all("SELECT id, title, IFNULL(body, '-') AS body FROM notes WHERE title LIKE ? ORDER BY id", '%b%',
        (e, rows) => { out.search = rows; });
      db.get('SELECT count(*) AS n, sum(stars) AS total FROM notes', (e, row) => { out.count = [row.n, row.total]; });
      db.all('SELECT title, stars FROM notes WHERE stars >= ? ORDER BY stars DESC, id LIMIT 2', 3,
        (e, rows) => { out.top = rows; });
      db.run('UPDATE notes SET stars = stars + 1 WHERE stars < ?', 3, function updated() { out.updated = this.changes; });
      db.get('SELECT * FROM notes WHERE id = ?', 999, (e, row) => { out.missing = row ?? null; });
      db.get("SELECT n.title || ':' || t.tag AS j FROM notes n JOIN tags t ON t.note_id = n.id",
        (e, row) => { out.joined = row.j; });
      db.close(() => console.log(JSON.stringify(out)));
    });
  });
});
