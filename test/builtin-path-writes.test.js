/**
 * Built-in paths that skip the WAC hook (#670): the exemption is for requests
 * with their own route. One that reaches pod storage gets the WAC check.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import path from 'path';
import { startTestServer, stopTestServer, createTestPod } from './helpers.js';
import { createToken } from '../src/auth/token.js';

const DATA = './data';
const AP = 'application/activity+json';
const ISSUER = 'http://pod.test/';

const WRITES = [
  ['PUT', 'text/plain', 'x'],
  ['POST', 'text/plain', 'x'],
  ['PATCH', 'application/sparql-update', 'INSERT DATA { <#a> <#b> <#c> }'],
  ['DELETE']
];

// Paths under each exemption in the WAC hook that no specific route handles.
// Add one here when adding an exemption.
const UNHANDLED = [
  '/.well-known/probe.txt',
  '/.well-known/webledgers/webledgers.json',
  '/.well-known/webledgers/',
  '/idp/probe.txt',
  '/idp/a/b/probe.txt',
  '/.notifications',
  '/relay/probe.txt',
  '/relayprobe.txt',
  '/api/v1/apps',
  '/mcp?probe',
  '/mash.css',
  '/mash.css.probe',
  '/mashlib.min.js',
  '/storage/me/probe.txt'
];

async function snapshot() {
  const out = {};
  const walk = async (dir) => {
    for (const e of await fs.readdir(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { out[p] = 'dir'; await walk(p); } else out[p] = await fs.readFile(p, 'utf8');
    }
  };
  await walk(DATA);
  return out;
}

for (const [label, options] of [
  ['default options', {}],
  ['multi-user, features on', {
    idp: true, idpIssuer: ISSUER, activitypub: true, nostr: true, notifications: true, mcp: true
  }],
  ['single-user, features on', {
    singleUser: true, idp: true, idpIssuer: ISSUER, activitypub: true, nostr: true, notifications: true, mcp: true
  }]
]) {
  describe(`anonymous writes to built-in paths, ${label}`, () => {
    let baseUrl;

    before(async () => {
      ({ baseUrl } = await startTestServer(options));
      await fs.outputFile(path.join(DATA, '.well-known/webledgers/webledgers.json'), '{"entries":[]}');
      await fs.outputFile(path.join(DATA, 'mash.css'), 'body{}');
      await fs.outputFile(path.join(DATA, 'idp/probe.txt'), 'kept');
    });
    after(stopTestServer);

    for (const [method, type, body] of WRITES) {
      it(`${method} is refused and changes nothing`, async () => {
        const initial = await snapshot();
        for (const target of UNHANDLED) {
          const headers = type ? { 'Content-Type': type } : {};
          const res = await fetch(baseUrl + target, { method, headers, body });
          // These have a POST route when their feature is on, which answers for itself.
          if (method === 'POST' && /^\/(mcp|api)/.test(target) && options.mcp) continue;
          assert.ok([401, 403, 404, 405].includes(res.status), `${method} ${target} -> ${res.status}`);
        }
        assert.deepStrictEqual(await snapshot(), initial);
      });
    }

    it('keeps /.well-known/ files publicly readable', async () => {
      for (const method of ['GET', 'HEAD']) {
        const res = await fetch(`${baseUrl}/.well-known/webledgers/webledgers.json`, { method });
        assert.strictEqual(res.status, 200, method);
      }
    });
  });
}

describe('built-in paths, access that must keep working', () => {
  it('an ActivityPub Accept header does not open the profile to writes', async () => {
    const { baseUrl } = await startTestServer({
      singleUser: true, idp: true, idpIssuer: ISSUER, activitypub: true
    });
    try {
      const url = `${baseUrl}/profile/card.jsonld`;
      const initial = await snapshot();
      for (const [method, type, body] of WRITES) {
        const headers = { Accept: AP, ...(type && { 'Content-Type': type }) };
        const res = await fetch(url, { method, headers, body });
        assert.strictEqual(res.status, 401, method);
      }
      assert.deepStrictEqual(await snapshot(), initial);
      const actor = await fetch(url, { headers: { Accept: AP } });
      assert.strictEqual(actor.status, 200);
      assert.match(actor.headers.get('content-type'), /activity\+json/);
    } finally {
      await stopTestServer();
    }
  });

  it('a single-user owner can write under /.well-known/, another user cannot', async () => {
    const { baseUrl } = await startTestServer({ singleUser: true, idp: true, idpIssuer: ISSUER });
    try {
      const url = `${baseUrl}/.well-known/note.txt`;
      const put = (webId) => fetch(url, {
        method: 'PUT',
        headers: { Authorization: `Bearer ${createToken(webId, 60)}`, 'Content-Type': 'text/plain' },
        body: 'x'
      });
      assert.strictEqual((await put('https://other.example/card#me')).status, 403);
      assert.strictEqual((await fetch(url)).status, 404);
      assert.strictEqual((await put(`${baseUrl}/profile/card.jsonld#me`)).status, 201);
    } finally {
      await stopTestServer();
    }
  });

  it('unknown /idp/ paths are 404 and login routes still answer', async () => {
    const { baseUrl } = await startTestServer({ idp: true, idpIssuer: ISSUER });
    try {
      assert.strictEqual((await fetch(`${baseUrl}/idp/nope`)).status, 404);
      assert.strictEqual((await fetch(`${baseUrl}/idp`)).status, 200);
      assert.strictEqual((await fetch(`${baseUrl}/idp/register`)).status, 200);
      assert.strictEqual((await fetch(`${baseUrl}/.well-known/openid-configuration`)).status, 200);
      const login = await fetch(`${baseUrl}/idp/credentials`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
      });
      assert.strictEqual(login.status, 400);
      // A preflight answers the same whether or not a file exists there.
      await fs.outputFile(path.join(DATA, 'idp/probe.txt'), 'x');
      for (const target of ['/idp/probe.txt', '/idp/nope', '/idp/credentials']) {
        const res = await fetch(baseUrl + target, { method: 'OPTIONS', headers: { Origin: 'https://app.example' } });
        assert.strictEqual(res.status, 204, target);
        assert.strictEqual(res.headers.get('link'), null, target);
        assert.strictEqual(res.headers.get('access-control-allow-origin'), 'https://app.example', target);
        assert.match(res.headers.get('access-control-allow-methods'), /POST/, target);
      }
    } finally {
      await stopTestServer();
    }
  });

  it('without the IdP, /idp/ is an ordinary path under WAC', async () => {
    const { baseUrl } = await startTestServer();
    try {
      const { token } = await createTestPod('idp');
      const put = (headers) => fetch(`${baseUrl}/idp/note.txt`, {
        method: 'PUT', headers: { 'Content-Type': 'text/plain', ...headers }, body: 'x'
      });
      assert.strictEqual((await put({})).status, 401);
      assert.strictEqual((await put({ Authorization: `Bearer ${token}` })).status, 201);
    } finally {
      await stopTestServer();
    }
  });
});
