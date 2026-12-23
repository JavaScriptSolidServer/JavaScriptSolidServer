/**
 * Container listing ETags come from what the listing shows (#318, #359).
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import { containerEtag } from '../src/ldp/container.js';
import {
  startTestServer,
  stopTestServer,
  request,
  createTestPod,
  assertStatus
} from './helpers.js';

const DIR = '/ctag/public/box/';
const DISK = './data/ctag/public/box/';
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const listing = (headers = {}) => request(DIR, { headers: { Accept: 'application/ld+json', ...headers }, auth: 'ctag' });
const tagOf = async () => {
  const res = await listing();
  await res.text();
  return res.headers.get('ETag');
};
const put = (name, body) => request(DIR + name, {
  method: 'PUT',
  headers: { 'Content-Type': 'text/plain' },
  body,
  auth: 'ctag'
});

describe('Container ETags', () => {
  before(async () => {
    await startTestServer();
    await createTestPod('ctag');
    await put('a.txt', 'one');
  });

  after(async () => {
    await stopTestServer();
  });

  it('changes when a child file is edited on disk (#318)', async () => {
    const before = await tagOf();
    await wait(20);
    await fs.writeFile(DISK + 'a.txt', 'one two three');
    const res = await listing({ 'If-None-Match': before });
    assertStatus(res, 200);
    assert.notStrictEqual(res.headers.get('ETag'), before);
  });

  it('stays the same when a hidden file changes (#359)', async () => {
    const before = await tagOf();
    await fs.writeFile(DISK + '.internal.json', '{"n":1}');
    await wait(20);
    await fs.writeFile(DISK + '.internal.json', '{"n":22}');
    const res = await listing({ 'If-None-Match': before });
    assertStatus(res, 304);
    assert.strictEqual(res.headers.get('ETag'), before);
  });

  it('changes when a visible file is added and again when it is removed', async () => {
    const t1 = await tagOf();
    await put('b.txt', 'bee');
    const t2 = await tagOf();
    assert.notStrictEqual(t2, t1);
    await request(DIR + 'b.txt', { method: 'DELETE', auth: 'ctag' });
    const t3 = await tagOf();
    assert.notStrictEqual(t3, t2);
  });

  it('gives the same tag on GET and HEAD', async () => {
    const head = await request(DIR, { method: 'HEAD', headers: { Accept: 'application/ld+json' }, auth: 'ctag' });
    assert.strictEqual(head.headers.get('ETag'), await tagOf());
  });

  it('DELETE of a folder honours If-Match with the listing tag', async () => {
    const dir = '/ctag/public/gone/';
    await request(dir + 'x.txt', { method: 'PUT', headers: { 'Content-Type': 'text/plain' }, body: 'x', auth: 'ctag' });
    await request(dir + 'x.txt', { method: 'DELETE', auth: 'ctag' });
    const res = await request(dir, { headers: { Accept: 'application/ld+json' }, auth: 'ctag' });
    await res.text();
    const tag = res.headers.get('ETag');
    assertStatus(await request(dir, { method: 'DELETE', headers: { 'If-Match': '"stale"' }, auth: 'ctag' }), 412);
    const ok = await request(dir, { method: 'DELETE', headers: { 'If-Match': tag }, auth: 'ctag' });
    assert.ok(ok.status >= 200 && ok.status < 300, `expected 2xx, got ${ok.status}`);
  });
});

describe('containerEtag()', () => {
  it('changes when one visible child is swapped for another (same count)', () => {
    const a = containerEtag([{ name: 'a.txt', isDirectory: false }]);
    const b = containerEtag([{ name: 'b.txt', isDirectory: false }]);
    assert.notStrictEqual(a, b);
  });

  it('ignores hidden entries and entry order', () => {
    const plain = containerEtag([{ name: 'a.txt', isDirectory: false }, { name: 'sub', isDirectory: true }]);
    const withHidden = containerEtag([{ name: 'sub', isDirectory: true }, { name: '.quota.json', isDirectory: false }, { name: 'a.txt', isDirectory: false }]);
    assert.strictEqual(plain, withHidden);
  });

  it('a name with tabs and newlines cannot pass for two entries', () => {
    const one = containerEtag([{ name: 'x\tf\t\t\ny', isDirectory: false }]);
    const two = containerEtag([{ name: 'x', isDirectory: false }, { name: 'y', isDirectory: false }]);
    assert.notStrictEqual(one, two);
  });

  it('tells a file from a folder of the same name', () => {
    assert.notStrictEqual(
      containerEtag([{ name: 'x', isDirectory: false }]),
      containerEtag([{ name: 'x', isDirectory: true }])
    );
  });
});
