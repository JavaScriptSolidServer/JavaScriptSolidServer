/**
 * NIP-98: an event signed for another server is refused (#666). The request's
 * host comes from headers the sender controls, so the `u` tag is also held to
 * the address the operator configured, when there is one.
 */

import { describe, it, after } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import os from 'os';
import path from 'path';
import { spawn } from 'child_process';
import { createServer } from '../src/server.js';
import { nip98Token, generateSecretKey } from '../src/nostr/event.js';
import { findFreePort } from '../src/utils/port.js';

const PATH = '/private/x.txt';

/** Headers as a proxy for `host` would send them, with an event signed for `signed`. */
const headersFor = (signed, host = new URL(signed).host) => ({
  accept: 'application/json',
  'x-forwarded-proto': new URL(signed).protocol.slice(0, -1),
  'x-forwarded-host': host,
  authorization: `Nostr ${nip98Token(signed, 'GET', generateSecretKey())}`
});

// The resource is nobody's: an accepted login is 403, a refused one 401.
const ACCEPTED = 403;
const REFUSED = 401;

describe('NIP-98 events are held to the configured host (#666)', () => {
  const status = async (publicHost, signed) => {
    const server = createServer({ logger: false, publicHost });
    try {
      return (await server.inject({ url: PATH, headers: headersFor(signed) })).statusCode;
    } finally {
      await server.close();
    }
  };

  for (const [signed, expected] of [
    ['https://pod.example', ACCEPTED],
    ['https://pod.example:8443', ACCEPTED],
    ['https://alice.pod.example', ACCEPTED],
    ['http://localhost:4443', ACCEPTED],
    ['http://127.0.0.1:4443', ACCEPTED],
    ['http://192.168.1.5:4443', ACCEPTED],
    ['http://10.0.0.7:4443', ACCEPTED],
    ['http://[::1]:4443', ACCEPTED],
    ['http://myserver.local:4443', ACCEPTED],
    ['https://other.example', REFUSED],
    ['https://evilpod.example', REFUSED],
    ['https://pod.example.other.example', REFUSED],
    ['https://8.8.8.8', REFUSED],
    // Names that only look like private addresses.
    ['https://10.0.evil.example', REFUSED],
    ['https://127.evil.example', REFUSED]
  ]) {
    it(`${signed} is ${expected === ACCEPTED ? 'accepted' : 'refused'} on pod.example`, async () => {
      assert.strictEqual(await status('pod.example', signed + PATH), expected);
    });
  }

  for (const written of ['Pod.Example', 'pod.example:8443', 'https://pod.example/']) {
    it(`understands the configured host written as ${written}`, async () => {
      assert.strictEqual(await status(written, `https://pod.example${PATH}`), ACCEPTED);
      assert.strictEqual(await status(written, `https://other.example${PATH}`), REFUSED);
    });
  }

  it('warns when the configured host cannot be read', async (t) => {
    const warn = t.mock.method(console, 'warn', () => {});
    const warnings = () => warn.mock.calls.filter(c => /cannot read/.test(c.arguments[0])).length;
    await status('pod.example', `https://pod.example${PATH}`);
    assert.strictEqual(warnings(), 0);
    await status('pod example', `https://pod.example${PATH}`);
    assert.strictEqual(warnings(), 1);
  });

  it('accepts any matching host when none is configured', async () => {
    assert.strictEqual(await status(undefined, `https://pod.example${PATH}`), ACCEPTED);
  });
});

describe('jss start: which address counts as configured (#666)', () => {
  const children = [];
  const dirs = [];
  after(async () => {
    for (const child of children) child.kill();
    for (const dir of dirs) await fs.remove(dir);
  });

  async function start(args) {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'jss-nip98-'));
    dirs.push(root);
    const port = await findFreePort(20000 + Math.floor(Math.random() * 20000), '127.0.0.1');
    const env = { ...process.env, HOME: root, TOKEN_SECRET: 'test' };
    for (const key of Object.keys(env)) if (key.startsWith('JSS_')) delete env[key];
    children.push(spawn(process.execPath,
      ['bin/jss.js', 'start', '--host', '127.0.0.1', '--port', String(port), '--root', root, '--quiet', ...args],
      { env, stdio: 'ignore' }));
    const base = `http://127.0.0.1:${port}`;
    for (let i = 0; i < 100; i++) {
      if (await fetch(base).then(() => true, () => false)) return base;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error('jss did not start');
  }

  const status = async (base, signed) =>
    (await fetch(base + PATH, { headers: headersFor(signed + PATH) })).status;

  it('--idp-issuer, with the built-in IdP', async () => {
    const base = await start(['--idp', '--idp-issuer', 'https://pod.example']);
    assert.strictEqual(await status(base, 'https://pod.example'), ACCEPTED);
    assert.strictEqual(await status(base, 'https://other.example'), REFUSED);
  });

  it('--base-domain', async () => {
    const base = await start(['--subdomains', '--base-domain', 'pod.example']);
    assert.strictEqual(await status(base, 'https://alice.pod.example'), ACCEPTED);
    assert.strictEqual(await status(base, 'https://other.example'), REFUSED);
  });

  it('not the address JSS guesses when none is given', async () => {
    const base = await start(['--idp']);
    assert.strictEqual(await status(base, 'https://pod.example'), ACCEPTED);
  });

  it('not the address of an external IdP', async () => {
    const base = await start(['--no-idp', '--idp-issuer', 'https://login.example']);
    assert.strictEqual(await status(base, 'https://pod.example'), ACCEPTED);
  });
});
