/**
 * ActivityPub outbox: reading is public, posting needs the pod owner's login.
 */

import { describe, it, after, before } from 'node:test';
import assert from 'node:assert';
import { startTestServer, stopTestServer, createTestPod } from './helpers.js';
import { createToken } from '../src/auth/token.js';
import { getPosts } from '../src/ap/store.js';

const ISSUER = 'http://pod.test/';
const STRANGER = 'https://stranger.example/profile/card.jsonld#me';

const post = (baseUrl, content, token, query = '') =>
  fetch(`${baseUrl}/profile/card.jsonld/outbox${query}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }) },
    body: JSON.stringify({ type: 'Note', content })
  });
const saved = (content) => getPosts(100).some(p => p.content === content);

for (const [label, singleUserName, owner] of [
  ['root pod', null, `${ISSUER}profile/card.jsonld#me`],
  ['named pod', 'alice', `${ISSUER}alice/profile/card.jsonld#me`]
]) {
  describe(`ActivityPub outbox, single-user ${label}`, () => {
    let baseUrl;
    before(async () => {
      ({ baseUrl } = await startTestServer({
        singleUser: true, singleUserName, idpIssuer: ISSUER, activitypub: true
      }));
    });
    after(stopTestServer);

    it('lets the owner post, and anyone read', async () => {
      assert.strictEqual((await post(baseUrl, 'from the owner', createToken(owner, 3600))).status, 201);
      const res = await fetch(`${baseUrl}/profile/card.jsonld/outbox`);
      assert.strictEqual(res.status, 200);
      assert.ok((await res.json()).orderedItems.some(i => i.object.content === 'from the owner'));
    });

    it('asks an anonymous client to authenticate', async () => {
      for (const query of ['', '?x=1']) {
        const res = await post(baseUrl, 'anonymous', null, query);
        assert.strictEqual(res.status, 401);
        assert.ok(res.headers.get('www-authenticate'));
      }
      assert.ok(!saved('anonymous'));
    });

    it('refuses any other identity', async () => {
      assert.strictEqual((await post(baseUrl, 'stranger', createToken(STRANGER, 3600))).status, 403);
      assert.ok(!saved('stranger'));
    });
  });
}

describe('ActivityPub outbox, multi-user', () => {
  after(stopTestServer);

  it('has no single owner, so nobody can post', async () => {
    const { baseUrl } = await startTestServer({ activitypub: true });
    const { token } = await createTestPod('alice');
    assert.strictEqual((await post(baseUrl, 'multi-user', token)).status, 403);
    assert.ok(!saved('multi-user'));
  });
});
