/**
 * ActivityPub. Outbox: reading is public, posting needs the pod owner's login.
 * Inbox: a message must be signed by the actor it claims to come from.
 */

import { describe, it, after, before, beforeEach } from 'node:test';
import assert from 'node:assert';
import { startTestServer, stopTestServer, createTestPod } from './helpers.js';
import { createToken } from '../src/auth/token.js';
import { auth } from 'microfed';
import { getPosts, getFollowers, getActivities, addFollower, removeFollower } from '../src/ap/store.js';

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

    it('delivers to followers, but not to a private address', async (t) => {
      const inboxes = ['https://remote.example/inbox', 'http://10.0.0.5/inbox', 'http://localhost:1/inbox'];
      inboxes.forEach((inbox, i) => addFollower(`https://remote.example/${i}`, inbox));
      t.after(() => inboxes.forEach((_, i) => removeFollower(`https://remote.example/${i}`)));
      const contacted = [];
      const realFetch = globalThis.fetch;
      t.mock.method(globalThis, 'fetch', async (url, init) => {
        if (String(url).startsWith(baseUrl)) return realFetch(url, init);
        contacted.push(String(url));
        return new Response(null, { status: 202 });
      });
      assert.strictEqual((await post(baseUrl, 'to followers', createToken(owner, 3600))).status, 201);
      assert.deepStrictEqual(contacted, [inboxes[0]]);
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

describe('ActivityPub inbox', () => {
  const ALICE = 'https://remote.example/users/alice';
  const MALLORY = 'https://mallory.example/users/mallory';
  const TYPE = 'application/activity+json';
  const keys = { [ALICE]: auth.generateKeypair(), [MALLORY]: auth.generateKeypair() };
  const actorDoc = (id, keyId = `${id}#main-key`) => ({
    id, type: 'Person', inbox: `${id}/inbox`,
    publicKey: { id: keyId, owner: id, publicKeyPem: keys[id].publicKey }
  });

  let baseUrl;
  let remote;    // url -> document served by the stand-in remote servers
  let delivered; // urls JSS posted to
  let requests;  // every [url, init] JSS sent out
  const realFetch = globalThis.fetch;

  before(async () => {
    ({ baseUrl } = await startTestServer({ activitypub: true }));
    globalThis.fetch = async (url, init) => {
      if (String(url).startsWith(baseUrl)) return realFetch(url, init);
      requests.push([String(url), init]);
      if (init?.method === 'POST') {
        delivered.push(String(url));
        return new Response(null, { status: 202 });
      }
      const doc = remote[String(url)];
      return doc ? Response.json(doc) : new Response('', { status: 404 });
    };
  });
  after(async () => {
    globalThis.fetch = realFetch;
    await stopTestServer();
  });
  beforeEach(() => {
    remote = { [ALICE]: actorDoc(ALICE), [MALLORY]: actorDoc(MALLORY) };
    delivered = [];
    requests = [];
  });

  let n = 0;
  const message = (type, actor, object = `${baseUrl}/profile/card.jsonld#me`) =>
    ({ id: `${actor}/activities/${++n}`, type, actor, object });

  /** Send `activity`, signed by `signer` unless it is null. `change` edits the headers after signing. */
  async function send(activity, signer, { key = keys[signer], keyId = `${signer}#main-key`, body, signedFor, change } = {}) {
    const url = `${baseUrl}/inbox`;
    const text = JSON.stringify(activity);
    const headers = {
      'Content-Type': TYPE,
      ...(signer && auth.sign({ privateKey: key.privateKey, keyId, method: 'POST', url: signedFor || url, body: text }))
    };
    change?.(headers);
    return (await fetch(url, { method: 'POST', headers, body: body ?? text })).status;
  }
  const follows = (actor) => getFollowers().some(f => f.actor === actor);
  const stored = (activity) => getActivities(1000).some(a => a.id === activity.id);

  it('accepts a signed follow and unfollow', async () => {
    const follow = message('Follow', ALICE);
    assert.strictEqual(await send(follow, ALICE), 202);
    assert.ok(follows(ALICE));
    assert.ok(stored(follow));
    assert.deepStrictEqual(delivered, [`${ALICE}/inbox`]);
    assert.strictEqual(await send(message('Undo', ALICE, follow), ALICE), 202);
    assert.ok(!follows(ALICE));
  });

  it('accepts a key that has its own URL', async () => {
    const keyId = `${ALICE}/main-key`;
    remote[ALICE] = actorDoc(ALICE, keyId);
    // Servers answer there with the actor, or with just the key.
    for (const doc of [remote[ALICE], remote[ALICE].publicKey]) {
      remote[keyId] = doc;
      assert.strictEqual(await send(message('Like', ALICE), ALICE, { keyId }), 202);
    }
  });

  it('refuses a key that names an owner who does not publish it', async () => {
    const keyId = `${MALLORY}/main-key`;
    remote[keyId] = { ...actorDoc(MALLORY, keyId).publicKey, owner: ALICE };
    assert.strictEqual(await send(message('Follow', ALICE), MALLORY, { keyId }), 401);
    assert.ok(!follows(ALICE));
  });

  it('accepts a sender that has changed its key', async () => {
    assert.strictEqual(await send(message('Like', ALICE), ALICE), 202);
    const key = auth.generateKeypair();
    remote[ALICE].publicKey.publicKeyPem = key.publicKey;
    assert.strictEqual(await send(message('Like', ALICE), ALICE, { key }), 202);
    assert.strictEqual(await send(message('Like', ALICE), ALICE), 401, 'the old key no longer works');
  });

  for (const [label, signer, options] of [
    ['no signature', null],
    ['an unreadable signature', ALICE, { change: h => { h.Signature = 'nonsense'; } }],
    ['the wrong key', ALICE, { key: keys[MALLORY] }],
    ['a body changed after signing', ALICE, { body: JSON.stringify({ type: 'Follow', actor: ALICE, id: 'changed' }) }],
    ['a signature that does not cover the body', ALICE, {
      change: h => { delete h.Digest; h.Signature = h.Signature.replace(' digest"', '"'); }
    }],
    ['a signature made for another server', ALICE, { signedFor: 'https://other.example/inbox' }]
  ]) {
    it(`refuses ${label}, and stores nothing`, async () => {
      const follow = message('Follow', ALICE);
      assert.strictEqual(await send(follow, signer, options), 401);
      assert.ok(!follows(ALICE));
      assert.ok(!stored(follow));
      assert.deepStrictEqual(delivered, []);
    });
  }

  it('refuses a validly signed message without a digest', async () => {
    // Signed over everything but the body, so the body could be swapped.
    const follow = message('Follow', ALICE);
    const headers = auth.sign({ privateKey: keys[ALICE].privateKey, keyId: `${ALICE}#main-key`, method: 'POST', url: `${baseUrl}/inbox` });
    const res = await fetch(`${baseUrl}/inbox`, {
      method: 'POST', headers: { ...headers, 'Content-Type': TYPE }, body: JSON.stringify(follow)
    });
    assert.strictEqual(res.status, 401);
    assert.ok(!stored(follow));
  });

  it('refuses a message signed by someone else', async () => {
    const follow = message('Follow', ALICE);
    assert.strictEqual(await send(follow, MALLORY), 403);
    assert.ok(!follows(ALICE));
    assert.ok(!stored(follow));
  });

  it('refuses a key document that claims to be another actor', async () => {
    for (const extra of [{}, { owner: MALLORY }]) {
      remote[MALLORY] = { ...actorDoc(MALLORY), id: ALICE, ...extra };
      assert.strictEqual(await send(message('Follow', ALICE), MALLORY), 401);
      assert.ok(!follows(ALICE));
    }
    assert.strictEqual(await send(message('Like', ALICE), ALICE), 202, 'the real one still works');
  });

  it('does not contact a private address to look up a sender', async () => {
    for (const host of ['localhost:1', '127.0.0.1:1', '10.0.0.5', '192.168.1.5', '169.254.169.254']) {
      const keyId = `http://${host}/users/alice#main-key`;
      assert.strictEqual(await send(message('Follow', ALICE), ALICE, { keyId }), 401);
      assert.deepStrictEqual(requests, [], host);
    }
  });

  it('does not deliver to a private address', async () => {
    remote[ALICE].inbox = 'http://10.0.0.5/inbox';
    assert.strictEqual(await send(message('Follow', ALICE), ALICE), 202);
    assert.deepStrictEqual(delivered, []);
  });

  it('limits the size of a sender document', async () => {
    remote[ALICE].summary = 'x'.repeat(2 * 1024 * 1024);
    assert.strictEqual(await send(message('Like', ALICE), ALICE), 401);
  });

  it('has a time limit and does not follow redirects blindly', async () => {
    assert.strictEqual(await send(message('Follow', ALICE), ALICE), 202);
    assert.deepStrictEqual(requests.map(([url]) => url), [ALICE, `${ALICE}/inbox`]);
    for (const [url, init] of requests) {
      assert.ok(init.signal instanceof AbortSignal, url);
      assert.strictEqual(init.redirect, 'manual', url);
    }
    assert.match(requests[0][1].headers['User-Agent'], /^JSS/);
  });
});
