/**
 * Rate limits (#672, #356): go over each declared limit and expect a 429.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import { startTestServer, stopTestServer } from './helpers.js';
import { parseRateLimit, parseTrustProxy, loadConfig } from '../src/config.js';

const FORM = 'application/x-www-form-urlencoded';

/** Statuses of `count` identical requests, plus the last response. */
async function send(url, count, { method = 'POST', headers = {}, body = '{}' } = {}) {
  const statuses = [];
  let last;
  for (let i = 0; i < count; i++) {
    last = await fetch(url, {
      method,
      redirect: 'manual',
      headers: method === 'GET' ? headers : { 'Content-Type': 'application/json', ...headers },
      body: method === 'GET' ? undefined : body
    });
    statuses.push(last.status);
    if (i < count - 1) await last.arrayBuffer();
  }
  return { statuses, last };
}

async function assertLimit(url, max, options) {
  const { statuses, last } = await send(url, max + 1, options);
  assert.ok(!statuses.slice(0, max).includes(429), `limited early: ${statuses}`);
  assert.strictEqual(statuses[max], 429, `not limited: ${statuses}`);
  return last;
}

describe('rate limits', () => {
  let baseUrl;

  before(async () => {
    ({ baseUrl } = await startTestServer({
      rateLimit: true, writeRateLimit: 8, idp: true, idpIssuer: 'http://pod.test/', activitypub: true
    }));
  });
  after(stopTestServer);

  for (const [method, path, max, options] of [
    ['POST', '/idp/credentials', 10],
    ['PUT', '/idp/credentials', 10],
    ['DELETE', '/idp/account', 5],
    ['GET', '/idp/account/export', 3],
    ['POST', '/idp/account/delete', 5, { headers: { 'Content-Type': FORM }, body: 'a=b' }],
    ['POST', '/idp/interaction/x', 10, { headers: { 'Content-Type': FORM }, body: 'a=b' }],
    ['POST', '/idp/interaction/x/login', 10, { headers: { 'Content-Type': FORM }, body: 'a=b' }],
    ['POST', '/idp/interaction/x/schnorr-login', 10],
    ['POST', '/idp/register', 5, { headers: { 'Content-Type': FORM }, body: 'a=b' }],
    ['POST', '/idp/passkey/register/options', 10],
    ['POST', '/idp/passkey/register/verify', 10],
    ['POST', '/idp/passkey/login/options', 10],
    ['POST', '/idp/passkey/login/verify', 10],
    ['POST', '/oauth/authorize', 10],
    ['POST', '/oauth/token', 10],
    ['POST', '/.pods', 5],
    ['PUT', '/x.txt', 8],
    ['POST', '/x/', 8],
    ['POST', '/', 8],
    ['PATCH', '/x.txt', 8],
    ['DELETE', '/x.txt', 8]
  ]) {
    it(`${method} ${path} allows ${max}`, async () => {
      await assertLimit(baseUrl + path, max, { method, ...options });
    });
  }

  it('answers with a readable 429', async () => {
    const { last } = await send(`${baseUrl}/idp/credentials`, 11, { headers: { Origin: 'https://app.example' } });
    assert.strictEqual(last.status, 429);
    const wait = Number(last.headers.get('retry-after'));
    assert.ok(wait > 0 && wait <= 60, `retry-after ${wait}`);
    assert.strictEqual(last.headers.get('access-control-allow-origin'), 'https://app.example');
    const body = await last.json();
    assert.strictEqual(body.error, 'Too Many Requests');
    assert.match(body.message, /Try again in \d+ seconds/);
  });

  it('does not limit reads', async () => {
    const { statuses } = await send(`${baseUrl}/.well-known/openid-configuration`, 40, { method: 'GET' });
    assert.deepStrictEqual([...new Set(statuses)], [200]);
  });
});

describe('rate limits, client address', () => {
  after(stopTestServer);

  const statusesWithRotatingAddress = async (options) => {
    const { baseUrl } = await startTestServer({ rateLimit: true, writeRateLimit: 3, ...options });
    const out = [];
    for (let i = 0; i < 5; i++) {
      // A proxy appends the address it saw to whatever the client sent.
      const res = await fetch(`${baseUrl}/x.txt`, {
        method: 'PUT', body: 'x', headers: { 'X-Forwarded-For': `10.9.9.${i}, 203.0.113.7` }
      });
      out.push(res.status);
    }
    await stopTestServer();
    return out;
  };

  it('behind a local proxy, counts the address the proxy saw, not the one claimed', async () => {
    assert.deepStrictEqual(await statusesWithRotatingAddress(), [401, 401, 401, 429, 429]);
  });

  it('works on localhost, a LAN and in a container without a setting (#675)', async (t) => {
    const { server } = await startTestServer({ rateLimit: true, writeRateLimit: 1 });
    t.after(stopTestServer);
    const put = async (remoteAddress, visitor) => (await server.inject({
      method: 'PUT', url: '/x.txt', payload: 'x', remoteAddress,
      headers: visitor ? { 'x-forwarded-for': visitor } : {}
    })).statusCode;
    let n = 0;
    for (const proxy of ['127.0.0.1', '::1', '192.168.1.5', '10.0.2.100', '172.17.0.1']) {
      // Two visitors behind the proxy each get their own limit.
      const visitors = [`203.0.113.${++n}`, `203.0.113.${++n}`];
      assert.deepStrictEqual([await put(proxy, visitors[0]), await put(proxy, visitors[1]), await put(proxy, visitors[0])], [401, 401, 429], proxy);
      // And without a proxy, the address itself is what counts.
      assert.deepStrictEqual([await put(proxy), await put(proxy)], [401, 429], proxy);
    }
    // From the internet, a made-up address gains nothing.
    assert.deepStrictEqual([await put('198.18.0.1', '1.1.1.1'), await put('198.18.0.1', '2.2.2.2')], [401, 429]);
  });

  it('with no trusted proxy, ignores X-Forwarded-For', async () => {
    assert.deepStrictEqual(await statusesWithRotatingAddress({ trustProxy: false }), [401, 401, 401, 429, 429]);
  });

  it('behind a local proxy, counts clients separately', async () => {
    const { baseUrl } = await startTestServer({ rateLimit: true, writeRateLimit: 1 });
    for (const ip of ['203.0.113.1', '203.0.113.2']) {
      const { statuses } = await send(`${baseUrl}/x.txt`, 2, { method: 'PUT', headers: { 'X-Forwarded-For': ip } });
      assert.deepStrictEqual(statuses, [401, 429], ip);
    }
    await stopTestServer();
  });
});

describe('rate limits, settings', () => {
  after(stopTestServer);

  it('0 turns the write and sign-up limits off, but not login', async () => {
    const { baseUrl } = await startTestServer({
      rateLimit: true, writeRateLimit: 0, podRateLimit: 0, idp: true, idpIssuer: 'http://pod.test/'
    });
    for (const [method, path] of [['PUT', '/x.txt'], ['POST', '/.pods']]) {
      const { statuses } = await send(baseUrl + path, 30, { method });
      assert.ok(!statuses.includes(429), path);
    }
    const form = await send(`${baseUrl}/idp/register`, 30, { headers: { 'Content-Type': FORM }, body: 'a=b' });
    assert.ok(!form.statuses.includes(429));
    await assertLimit(`${baseUrl}/idp/credentials`, 10);
  });

  it('defaults and parses values', async () => {
    const config = await loadConfig({}, null);
    assert.deepStrictEqual([config.writeRateLimit, config.podRateLimit, config.trustProxy], [600, 5, 'loopback, linklocal, uniquelocal']);
    assert.strictEqual(parseRateLimit(undefined, 'writeRateLimit'), 600);
    assert.strictEqual(parseRateLimit('50', 'writeRateLimit'), 50);
    assert.strictEqual(parseRateLimit('0', 'podRateLimit'), 0);
    for (const bad of ['', 'lots', '-1', '1.5', -1, NaN, true]) {
      assert.throws(() => parseRateLimit(bad, 'writeRateLimit'), /Invalid writeRateLimit/, String(bad));
    }
    assert.strictEqual(parseTrustProxy(undefined), 'loopback, linklocal, uniquelocal');
    assert.strictEqual(parseTrustProxy('true'), true);
    assert.strictEqual(parseTrustProxy('false'), false);
    assert.strictEqual(parseTrustProxy('1'), 1);
    assert.strictEqual(parseTrustProxy('10.0.0.5, 10.1.0.0/16'), '10.0.0.5, 10.1.0.0/16');
  });
});
