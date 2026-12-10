const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const Database = require('better-sqlite3');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Create an isolated database for these tests.
const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'meridian-ca2-'));
const testDbPath = path.join(testDir, 'test-expenses.db');

process.env.APP_DB = testDbPath;
process.env.JWT_SECRET = 'ca2-test-secret-only';

function hashPassword(password) {
  return crypto.createHash('md5').update(password).digest('hex');
}

before(() => {
  const db = new Database(testDbPath);

  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY,
      username TEXT,
      password TEXT,
      name TEXT,
      role TEXT
    );

    CREATE TABLE claims (
      id INTEGER PRIMARY KEY,
      user_id INTEGER,
      merchant TEXT,
      amount REAL,
      note TEXT,
      status TEXT
    );
  `);

  const addUser = db.prepare(`
    INSERT INTO users (username, password, name, role)
    VALUES (?, ?, ?, ?)
  `);

  addUser.run('jdoe', hashPassword('password1'), 'Jane Doe', 'staff');
  addUser.run('rsmith', hashPassword('letmein'), 'Rob Smith', 'staff');
  addUser.run('achen', hashPassword('Summer2026'), 'Ada Chen', 'finance');
  addUser.run('admin', hashPassword('admin'), 'System Admin', 'admin');

  const addClaim = db.prepare(`
    INSERT INTO claims (user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, 'pending')
  `);

  addClaim.run(1, 'Dublin Coach', 24.50, 'Jane test claim');
  addClaim.run(2, 'Tesco', 18.20, 'Rob test claim');
  addClaim.run(3, 'Hotel Riu', 480, 'Finance test claim');
  addClaim.run(4, 'Amazon', 129.99, 'Admin test claim');

  db.close();
});

// Import the app only after setting the test database and secret.
const app = require('../server');

function authCookie(user) {
  const token = jwt.sign(user, process.env.JWT_SECRET, {
    algorithm: 'HS256'
  });

  return `token=${token}`;
}

const jane = {
  uid: 1,
  name: 'Jane Doe',
  role: 'staff'
};

const financeUser = {
  uid: 3,
  name: 'Ada Chen',
  role: 'finance'
};

const adminUser = {
  uid: 4,
  name: 'System Admin',
  role: 'admin'
};

test('unauthenticated users are redirected to login', async () => {
  const response = await request(app).get('/claim/1');

  assert.equal(response.status, 302);
  assert.equal(response.headers.location, '/login');
});

test('staff can view their own expense claim', async () => {
  const response = await request(app)
    .get('/claim/1')
    .set('Cookie', authCookie(jane));

  assert.equal(response.status, 200);
});

test('staff cannot view another staff member’s claim', async () => {
  const response = await request(app)
    .get('/claim/2')
    .set('Cookie', authCookie(jane));

  assert.equal(response.status, 403);
});

test('finance users can view another user’s claim', async () => {
  const response = await request(app)
    .get('/claim/2')
    .set('Cookie', authCookie(financeUser));

  assert.equal(response.status, 200);
});

test('admin users can view another user’s claim', async () => {
  const response = await request(app)
    .get('/claim/2')
    .set('Cookie', authCookie(adminUser));

  assert.equal(response.status, 200);
});

test('a claim that does not exist returns 404', async () => {
  const response = await request(app)
    .get('/claim/999')
    .set('Cookie', authCookie(jane));

  assert.equal(response.status, 404);
});