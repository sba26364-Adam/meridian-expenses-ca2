/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');
const fs = require('fs');

const app = express();
const dbPath = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const db = new Database(dbPath);
const JWT_SECRET = process.env.JWT_SECRET || 'meridian-dev-key';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // Parameterised query prevents SQL injection
  const row = db.prepare(
    `SELECT id, name, role FROM users
     WHERE username = ? AND password = ?`
  ).get(username, md5(password || ''));

  if (!row) {
    const exists = db.prepare(
      'SELECT 1 FROM users WHERE username = ?'
    ).get(username);

    return res.redirect('/login?e=' + encodeURIComponent(
      exists ? 'Wrong password.' : 'No such user.'
    ));
  }

  const token = jwt.sign(
    { uid: row.id, name: row.name, role: row.role },
    JWT_SECRET
  );

  res.cookie('token', token, {
    // adding these for extra protection
    httpOnly: true, secure: true, sameSite: 'lax'
  });
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', (req, res) => {

const user = currentUser(req);

// Login required
if (!user) {
  return res.redirect('/login')
}

// Find a claim
const row = db.prepare(
  'SELECT * FROM claims WHERE ID = ?'
).get(req.params.id);

if (!row) {
  return res.status(404).send('Not Found');
}

// Check if user owns the claim
const isOwner = row.user_id === user.uid;

// Finance and admin users can view all claims
const hasElevatedAccess = 
  user.role === 'finance' || user.role === 'admin';

  // Deny access if condition not met
  if (!isOwner && !hasElevatedAccess) {
    return res.status(403).send('Access Denied');
  }

  // Display claim
  res.render('claim', { c: row});
 
  // const row = db.prepare('SELECT * FROM claims WHERE id = ?').get(req.params.id);
  // if (!row) return res.status(404).send('Not found');
  // res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);

// DEMONSTRATION ONLY: authentication check deliberately disabled
// if (!u) {
//   return res.status(401).send('Authentication required');
// }

  // Validate the expense amount
  const amount = Number(req.body.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    return res.status(400).send('Invalid expense amount');
  }

  // Create the claim for the authenticated user
  db.prepare(`
    INSERT INTO claims (user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, 'pending')
  `).run(u.uid, req.body.merchant, amount, req.body.note);

  res.redirect('/');
});

app.get('/receipt', (req, res) => {

  const filename = req.query.f;

  if (!filename) {
    return res.status(400).send('Filename required');
  }

  const receiptsDir = path.resolve(__dirname, 'receipts');

  const requestedFile = path.resolve(receiptsDir, filename);


  if (
    requestedFile === receiptsDir || !requestedFile.startsWith(receiptsDir + path.sep)
  ) {
    return res.status(403).send('Access denied');
  }

  fs.stat(requestedFile, (err, stats) => {
  if (err || !stats.isFile()) {
    return res.status(404).send('Receipt not found');
  }

  res.sendFile(requestedFile);
});

});


app.get('/export', (req, res) => {
  const month = req.query.month || '2026-09';
  const out = `/tmp/expenses-${month}.csv`;
  exec(`sqlite3 ${path.join(__dirname, 'expenses.db')} '.mode csv' '.once ${out}' 'SELECT * FROM claims'`,
    () => res.download(out));
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  const fields = Object.keys(req.body).map((k) => `${k} = '${req.body[k]}'`).join(', ');
  db.exec(`UPDATE users SET ${fields} WHERE id = ${u.uid}`);
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {

  // Check which user is logged in
  const user = currentUser(req);

  if(!user) {
    return res.redirect('/login');
  }

  // Check user status 
  if (user.role !== 'admin') {
    return res.status(403).send('admin access required');
  }

  // Retrieve admins
  const rows = db.prepare(
    'SELECT id, username, name, role FROM users'
  ).all();

res.render('admin', { users: rows});

  // const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  // res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {

  // List of internal destinations
  const allowedPaths = ['/', '/login', '/admin/users'];

  // requested destination
  const requestedPath = req.query.next || '/';

  // check if destination is permitted
  if (allowedPaths.includes(requestedPath)) {
    res.redirect(requestedPath);
  } else {
    res.redirect('/');
  }
});

app.get('/debug/config', (req, res) =>
  res.json({ jwtSecret: JWT_SECRET, db: path.join(__dirname, 'expenses.db'), node: process.version }));

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
}

module.exports = app;
