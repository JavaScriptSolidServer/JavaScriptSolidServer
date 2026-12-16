/**
 * Invite-only sign-up (#34, #668): both ways of creating an account need a
 * code, a code is used up only by an account, and never more than maxUses times.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { startTestServer, stopTestServer } from './helpers.js';
import { createInvite, revokeInvite, listInvites, consumeInvite, releaseInvite } from '../src/idp/invites.js';

const ISSUER = 'http://pod.test/';
const PASSWORD = 'correct-horse';
let baseUrl;
let n = 0;
const newName = () => `user${++n}`;

const viaForm = async ({ name, password = PASSWORD, invite }) => {
  const res = await fetch(`${baseUrl}/idp/register`, {
    method: 'POST',
    body: new URLSearchParams({ username: name, password, confirmPassword: password, ...(invite && { invite }) })
  });
  const text = await res.text();
  return { status: res.status, text, created: text.includes('Account created!') };
};

const viaApi = async ({ name, password = PASSWORD, email = `${name}@example.com`, invite }) => {
  const res = await fetch(`${baseUrl}/.pods`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, email, password, invite })
  });
  return { status: res.status, text: await res.text(), created: res.status === 201 };
};

const usesOf = async (code) => (await listInvites()).find(i => i.code === code)?.uses;

for (const [label, signUp] of [['POST /idp/register', viaForm], ['POST /.pods', viaApi]]) {
  describe(`invite-only, ${label}`, () => {
    before(async () => {
      ({ baseUrl } = await startTestServer({ idp: true, idpIssuer: ISSUER, inviteOnly: true }));
    });
    after(stopTestServer);

    it('refuses a missing, unknown or revoked code and creates nothing', async () => {
      const { code: revoked } = await createInvite();
      await revokeInvite(revoked);
      for (const [invite, message] of [
        [undefined, /Invite code required/], ['NOTACODE', /Invalid invite code/], [revoked, /Invalid invite code/]
      ]) {
        const name = newName();
        const res = await signUp({ name, invite });
        assert.strictEqual(res.status, 403, String(invite));
        assert.match(res.text, message);
        assert.ok(!await fs.pathExists(`./data/${name}`));
      }
    });

    it('accepts a valid code, in any case, and uses it up', async () => {
      const { code } = await createInvite();
      assert.ok((await signUp({ name: newName(), invite: ` ${code.toLowerCase()} ` })).created);
      assert.strictEqual(await usesOf(code), 1);
      const again = await signUp({ name: newName(), invite: code });
      assert.strictEqual(again.status, 403);
      assert.match(again.text, /fully used/);
    });

    it('keeps the code when the sign-up is refused for another reason', async () => {
      const { code } = await createInvite({ maxUses: 2 });
      const taken = newName();
      assert.ok((await signUp({ name: taken, invite: code })).created);
      for (const bad of [{ name: taken }, { name: '..' }, { name: newName(), password: '' }]) {
        assert.ok(!(await signUp({ ...bad, invite: code })).created, JSON.stringify(bad));
        assert.strictEqual(await usesOf(code), 1, JSON.stringify(bad));
      }
      assert.ok((await signUp({ name: newName(), invite: code })).created);
    });

    it('gives the code back when the account cannot be created', async () => {
      const { code } = await createInvite({ maxUses: 2 });
      const name = newName();
      assert.ok((await signUp({ name, invite: code })).created);
      // The account still exists but its pod is gone, so account creation fails.
      await fs.remove(`./data/${name}`);
      assert.ok(!(await signUp({ name, invite: code })).created);
      assert.strictEqual(await usesOf(code), 1);
      assert.ok(!await fs.pathExists(`./data/${name}`), 'no half-made pod left behind');
    });

    it('gives a name to one of several sign-ups at once, and keeps its pod', async () => {
      const { code } = await createInvite({ maxUses: 10 });
      const name = newName();
      const results = await Promise.all(Array.from({ length: 5 }, (_, i) =>
        signUp({ name, email: `${name}-${i}@example.com`, invite: code })));
      assert.strictEqual(results.filter(r => r.created).length, 1);
      assert.ok(await fs.pathExists(`./data/${name}/profile/card.jsonld`), 'the pod is still there');
      assert.strictEqual(await usesOf(code), 1);
    });

    it('lets a code through no more than maxUses times at once', async () => {
      const { code } = await createInvite({ maxUses: 2 });
      const results = await Promise.all(Array.from({ length: 6 }, () => signUp({ name: newName(), invite: code })));
      assert.strictEqual(results.filter(r => r.created).length, 2);
      assert.strictEqual(results.filter(r => r.status === 403).length, 4);
      assert.strictEqual(await usesOf(code), 2);
    });
  });

  describe(`open registration, ${label}`, () => {
    before(async () => {
      ({ baseUrl } = await startTestServer({ idp: true, idpIssuer: ISSUER }));
    });
    after(stopTestServer);

    it('needs no code', async () => {
      assert.ok((await signUp({ name: newName() })).created);
    });
  });
}

describe('invite-only without the IdP', () => {
  after(stopTestServer);

  it('POST /.pods still needs a code', async () => {
    ({ baseUrl } = await startTestServer({ inviteOnly: true }));
    assert.strictEqual((await viaApi({ name: newName() })).status, 403);
    const { code } = await createInvite();
    assert.ok((await viaApi({ name: newName(), invite: code })).created);
  });
});

describe('invite codes', () => {
  before(() => startTestServer());
  after(stopTestServer);

  it('releasing never goes below zero or revives a revoked code', async () => {
    const { code } = await createInvite();
    await releaseInvite(code);
    assert.strictEqual(await usesOf(code), 0);
    await consumeInvite(code);
    await revokeInvite(code);
    await releaseInvite(code);
    assert.strictEqual(await usesOf(code), undefined);
  });

  it('loses nothing when many are created at once', async () => {
    const before = (await listInvites()).length;
    await Promise.all(Array.from({ length: 10 }, () => createInvite()));
    assert.strictEqual((await listInvites()).length, before + 10);
  });

  it('keeps the invites file private', { skip: process.platform === 'win32' }, async () => {
    const file = './data/.server/invites.json';
    const mode = async () => ((await fs.stat(file)).mode & 0o777).toString(8);
    await fs.remove(file);
    const { code } = await createInvite();
    assert.strictEqual(await mode(), '600', 'a new file');
    // Written in place: a replaced file could change owner.
    const { ino } = await fs.stat(file);
    // An operator's own choice survives every kind of write.
    for (const chosen of [0o600, 0o640]) {
      await fs.chmod(file, chosen);
      for (const write of [() => createInvite(), () => consumeInvite(code), () => releaseInvite(code)]) {
        await write();
        assert.strictEqual(await mode(), chosen.toString(8));
      }
    }
    await revokeInvite(code);
    assert.strictEqual(await mode(), '640');
    assert.strictEqual((await fs.stat(file)).ino, ino);
    assert.deepStrictEqual(await fs.readdir('./data/.server'), ['invites.json']);
  });

  it('the CLI makes codes that work, with --uses (#304)', async () => {
    const { stdout } = await promisify(execFile)(process.execPath, ['bin/jss.js', 'invite', 'create', '--uses', '2', '-r', './data']);
    const code = stdout.match(/invite code: (\w+)/)[1];
    for (const valid of [true, true, false]) assert.strictEqual((await consumeInvite(code)).valid, valid);
  });
});
