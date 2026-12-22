import { test } from 'node:test';
import assert from 'node:assert/strict';
import { monterBanc } from './banc.js';
import { adminComplet } from '../essai/inscription.js';

test('An authenticated Hub can announce and withdraw an update for administrators', async t => {
  const token = 'example-hub-' + 'x'.repeat(32);
  const s = await monterBanc({ env: { SOCLE_JETON_ADMIN_HUB: token } });
  t.after(() => s.fermer());
  const admin = s.client();
  await adminComplet(admin, { jeton: s.jeton });
  const guest = s.client();
  const hub = { entetes: { authorization: `Bearer ${token}` }, sansCsrf: true, origine: null };
  const path = '/api/compte/hub/update';
  const notice = { instance: 'i_example', hub: 'https://hub.example.org', version: '2.1.0' };
  const get = async () => (await admin.get('/api/compte/update')).json.update;
  assert.equal(await get(), null);
  assert.equal((await admin.post(path, notice)).status, 401);
  assert.equal((await guest.post(path, notice, hub)).status, 200);
  assert.equal((await guest.get('/api/compte/update')).status, 401);
  assert.equal((await get()).version, notice.version);
  assert.equal((await guest.post(path, { ...notice, hub: 'data:,text' }, hub)).status, 400);
  assert.equal((await guest.post(path, { clear: true }, hub)).status, 200);
  assert.equal(await get(), null);
});

test('A flaw is announced without an update, and only in the expected form', async t => {
  const token = 'example-hub-' + 'x'.repeat(32);
  const s = await monterBanc({ env: { SOCLE_JETON_ADMIN_HUB: token } });
  t.after(() => s.fermer());
  const admin = s.client();
  await adminComplet(admin, { jeton: s.jeton });
  const guest = s.client();
  const hub = { entetes: { authorization: `Bearer ${token}` }, sansCsrf: true, origine: null };
  const send = async body => (await guest.post('/api/compte/hub/update', body, hub)).status;
  const get = async () => (await admin.get('/api/compte/update')).json.update;
  const base = { instance: 'i_example', hub: 'https://hub.example.org' };
  const flaw = { id: 'CVE-2026-12345', severity: 'high', score: 7.5, fixed: false };
  assert.equal(await send({ ...base, advisories: [{ ...flaw, note: 'left out' }] }), 200);
  assert.deepEqual((await get()).advisories, [flaw]);
  assert.equal((await get()).version, '');
  assert.equal((await guest.get('/api/compte/update')).status, 401);
  assert.equal(await send({ ...base, version: '2.1.0', advisories: [{ ...flaw, score: null, fixed: true }] }), 200);
  assert.equal((await get()).version, '2.1.0');
  // The largest valid notice goes through the body limit.
  const longest = i => ({ id: 'GHSA-' + String(i).padStart(35, '0'), severity: 'critical', score: 9.8, fixed: false });
  assert.equal(await send({ ...base, version: '2.1.0', advisories: Array.from({ length: 20 }, (_, i) => longest(i)) }), 200);
  for (const bad of [{}, { advisories: [] }, { advisories: 'x' }, { advisories: Array.from({ length: 21 }, (_, i) => longest(i)) }, { version: '../x', advisories: [flaw] },
    ...[{ id: '<b>x</b>' }, { severity: 'urgent' }, { score: 11 }, { score: '7' }, { fixed: 'no' }].map(x => ({ advisories: [{ ...flaw, ...x }] }))]) {
    assert.equal(await send({ ...base, ...bad }), 400, JSON.stringify(bad).slice(0, 80));
  }
  assert.equal((await get()).advisories.length, 20);
  assert.equal(await send({ clear: true }), 200);
  assert.equal(await get(), null);
});
