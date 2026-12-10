const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const path = require('node:path');
const os = require('node:os');

process.env.APP_DB = process.env.APP_DB ||
  path.join(os.tmpdir(), 'meridian-ca2-test-expenses.db');

process.env.JWT_SECRET = 'ca2-test-secret-only';

const app = require('../server');

const staffToken = jwt.sign(
  { uid: 1, name: 'Jane Doe', role: 'staff' },
  process.env.JWT_SECRET,
  { algorithm: 'HS256' }
);

test('unauthenticated users cannot submit expense claims', async () => {
  const response = await request(app)
    .post('/claim/new')
    .send({
      merchant: 'Test Merchant',
      amount: '25.00',
      note: 'Unauthenticated test'
    });

  assert.equal(response.status, 401);
});

test('expense claims with zero or negative amounts are rejected', async () => {
  for (const amount of ['0', '-10']) {
    const response = await request(app)
      .post('/claim/new')
      .set('Cookie', `token=${staffToken}`)
      .send({
        merchant: 'Test Merchant',
        amount,
        note: 'Invalid amount test'
      });

    assert.equal(response.status, 400);
  }
});

test('expense claims with non-numeric amounts are rejected', async () => {
  const response = await request(app)
    .post('/claim/new')
    .set('Cookie', `token=${staffToken}`)
    .send({
      merchant: 'Test Merchant',
      amount: 'not-a-number',
      note: 'Invalid amount test'
    });

  assert.equal(response.status, 400);
});