/**
 * remoteStorage access control (#667): /storage/ skips WAC, so it is limited
 * to the pod owner and only exists in single-user mode.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import { startTestServer, stopTestServer, createTestPod } from './helpers.js';
import { createToken } from '../src/auth/token.js';

const ISSUER = 'http://pod.test/';
const STRANGER = 'https://stranger.example/profile/card.jsonld#me';
const RS_REL = 'http://tools.ietf.org/id/draft-dejong-remotestorage';

const bearer = (webId) => ({ Authorization: `Bearer ${createToken(webId, 3600)}` });

for (const [label, singleUserName, user, owner] of [
  ['root pod', null, 'me', `${ISSUER}profile/card.jsonld#me`],
  ['named pod', 'alice', 'alice', `${ISSUER}alice/profile/card.jsonld#me`]
]) {
  describe(`remoteStorage, single-user ${label}`, () => {
    let url;

    before(async () => {
      const { baseUrl } = await startTestServer({
        singleUser: true, singleUserName, idpIssuer: ISSUER, activitypub: true
      });
      url = `${baseUrl}/storage/${user}/documents/note.txt`;
    });
    after(stopTestServer);

    it('lets the owner write, read, list and delete', async () => {
      const headers = { ...bearer(owner), 'Content-Type': 'text/plain' };
      assert.strictEqual((await fetch(url, { method: 'PUT', headers, body: 'hello' })).status, 201);
      const read = await fetch(url, { headers: bearer(owner) });
      assert.strictEqual(read.status, 200);
      assert.strictEqual(await read.text(), 'hello');
      const list = await fetch(new URL('./', url), { headers: bearer(owner) });
      assert.ok((await list.json()).items['note.txt']);
      assert.strictEqual((await fetch(url, { method: 'DELETE', headers: bearer(owner) })).status, 200);
    });

    it('refuses any other authenticated identity', async () => {
      await fetch(url, { method: 'PUT', headers: { ...bearer(owner), 'Content-Type': 'text/plain' }, body: 'mine' });
      for (const method of ['GET', 'HEAD', 'PUT', 'DELETE']) {
        const body = method === 'PUT' ? 'changed' : undefined;
        const headers = { ...bearer(STRANGER), 'Content-Type': 'text/plain' };
        assert.strictEqual((await fetch(url, { method, headers, body })).status, 403, method);
      }
      assert.strictEqual(await (await fetch(url, { headers: bearer(owner) })).text(), 'mine');
    });

    it('asks an anonymous client to authenticate', async () => {
      assert.strictEqual((await fetch(url)).status, 401);
    });

    it('does not let requests the plugin has no route for reach pod storage', async () => {
      const { origin } = new URL(url);
      const userRoot = `${origin}/storage/${user}/`;
      for (const [method, target, type, body] of [
        ['PUT', `${origin}/storage/`, 'text/plain', ''],
        ['PUT', `${origin}/storage/loose.txt`, 'text/plain', 'x'],
        ['GET', `${origin}/storage/`],
        ['POST', userRoot, 'text/plain', 'x'],
        ['PATCH', `${userRoot}patched.jsonld`, 'application/sparql-update', 'INSERT DATA { <#a> <#b> <#c> }']
      ]) {
        const headers = type ? { 'Content-Type': type } : {};
        const res = await fetch(target, { method, headers, body });
        assert.strictEqual(res.status, 404, `${method} ${target}`);
      }
      const preflight = await fetch(url, {
        method: 'OPTIONS',
        headers: { Origin: 'https://app.example', 'Access-Control-Request-Method': 'PUT' }
      });
      assert.ok(preflight.ok);
      assert.strictEqual(preflight.headers.get('access-control-allow-origin'), 'https://app.example');
      assert.match(preflight.headers.get('access-control-allow-methods'), /PUT/);
    });

    it('advertises a working storage URL in WebFinger', async () => {
      const { origin, host } = new URL(url);
      const res = await fetch(`${origin}/.well-known/webfinger?resource=acct:me@${host}`);
      const link = (await res.json()).links.find(l => l.rel === RS_REL);
      assert.strictEqual((await fetch(link.href, { headers: bearer(owner) })).status, 200);
    });
  });
}

describe('remoteStorage, multi-user', () => {
  let baseUrl;
  let alice;
  let bob;

  before(async () => {
    ({ baseUrl } = await startTestServer({ activitypub: true }));
    alice = await createTestPod('alice');
    bob = await createTestPod('bob');
    const res = await fetch(`${baseUrl}/alice/private/note.txt`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${alice.token}`, 'Content-Type': 'text/plain' },
      body: 'mine'
    });
    assert.strictEqual(res.status, 201);
  });
  after(stopTestServer);

  it('does not serve pod files under /storage/', async () => {
    for (const { token } of [alice, bob]) {
      const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain' };
      for (const method of ['GET', 'HEAD', 'PUT', 'DELETE']) {
        const body = method === 'PUT' ? 'changed' : undefined;
        const res = await fetch(`${baseUrl}/storage/me/alice/private/note.txt`, { method, headers, body });
        assert.ok(res.status >= 400 && res.status < 500, `${method} ${res.status}`);
      }
    }
    const read = await fetch(`${baseUrl}/alice/private/note.txt`, {
      headers: { Authorization: `Bearer ${alice.token}` }
    });
    assert.strictEqual(await read.text(), 'mine');
  });

  it('does not advertise remoteStorage in WebFinger', async () => {
    const host = new URL(baseUrl).host;
    const res = await fetch(`${baseUrl}/.well-known/webfinger?resource=acct:me@${host}`);
    assert.strictEqual(res.status, 200);
    assert.ok(!(await res.json()).links.some(l => l.rel === RS_REL));
  });
});
