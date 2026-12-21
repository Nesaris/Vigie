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
