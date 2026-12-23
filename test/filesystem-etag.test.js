/**
 * File tags (ETags) must change when a file is replaced, even when the new
 * version has the same size and its modified time is put back to the old one
 * (as cp -p or rsync do). If-Match and If-Range rely on this.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import os from 'os';
import path from 'path';
import { stat } from '../src/storage/filesystem.js';

let TEST_ROOT;
let originalDataRoot;

describe('file ETag', () => {
  before(async () => {
    originalDataRoot = process.env.DATA_ROOT;
    TEST_ROOT = await fs.mkdtemp(path.join(os.tmpdir(), 'jss-etag-'));
    process.env.DATA_ROOT = TEST_ROOT;
  });

  after(async () => {
    if (originalDataRoot === undefined) delete process.env.DATA_ROOT;
    else process.env.DATA_ROOT = originalDataRoot;
    await fs.remove(TEST_ROOT);
  });

  it('is a quoted strong tag that stays the same while the file is unchanged', async () => {
    await fs.writeFile(path.join(TEST_ROOT, 'same.txt'), 'abcdefghij');
    const a = await stat('/same.txt');
    const b = await stat('/same.txt');
    assert.match(a.etag, /^"[0-9a-f]{32}"$/);
    assert.strictEqual(a.etag, b.etag);
    assert.strictEqual(a.size, 10);
    assert.ok(a.mtime instanceof Date);
  });

  it('changes for a same-size replacement with the old modified time restored', async () => {
    const file = path.join(TEST_ROOT, 'replaced.txt');
    // A whole-second time converts exactly, so both versions end up with the
    // very same mtime (a millisecond Date can round down by 1 ms on the way).
    const fixed = new Date('2020-01-01T00:00:00Z');
    await fs.writeFile(file, 'abcdefghij');
    await fs.utimes(file, fixed, fixed);
    const before = await stat('/replaced.txt');
    const oldTag = before.etag;

    // Let the clock move on, so the system gives the new version a new ctime.
    await new Promise((resolve) => setTimeout(resolve, 20));
    await fs.writeFile(file, '0123456789');
    await fs.utimes(file, fixed, fixed);

    const after = await stat('/replaced.txt');
    assert.strictEqual(after.mtime.getTime(), before.mtime.getTime());
    assert.strictEqual(after.size, 10);
    assert.notStrictEqual(after.etag, oldTag);
  });
});
