/**
 * The server asked for did:nostr documents is a setting (#665).
 */

import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'fs-extra';
import { nip98Token, generateSecretKey, getPublicKey } from '../src/nostr/event.js';
import { startTestServer, stopTestServer } from './helpers.js';

const WEBID = 'https://id.invalid/card#me';
const CUSTOM = 'https://did.invalid/.well-known/did/nostr';
const DEFAULT = 'https://nostr.social/.well-known/did/nostr';

/** Sign in with a key whose DID document is published only at `publishedAt`. */
async function signIn(t, { publishedAt, didNostrResolver, linksBack = true }) {
  const { server } = await startTestServer({ didNostrResolver });
  t.after(stopTestServer);
  await fs.outputFile('./data/shared/x.txt', 'hi');
  await fs.outputJson('./data/shared/.acl', {
    '@context': { acl: 'http://www.w3.org/ns/auth/acl#' },
    '@id': '#friend',
    '@type': 'acl:Authorization',
    'acl:agent': { '@id': WEBID },
    'acl:accessTo': { '@id': './' },
    'acl:default': { '@id': './' },
    'acl:mode': [{ '@id': 'acl:Read' }]
  });

  const key = generateSecretKey();
  const pubkey = getPublicKey(key);
  const documents = {
    [`${publishedAt}/${pubkey}.json`]: { id: `did:nostr:${pubkey}`, alsoKnownAs: [WEBID] },
    [WEBID]: { '@id': WEBID, ...(linksBack && { 'owl:sameAs': `did:nostr:${pubkey}` }) }
  };
  const asked = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    asked.push(String(url));
    const doc = documents[String(url)];
    return doc ? Response.json(doc) : new Response('', { status: 404 });
  });

  const url = 'http://localhost/shared/x.txt';
  const res = await server.inject({
    url,
    headers: { host: 'localhost', authorization: `Nostr ${nip98Token(url, 'GET', key)}` }
  });
  return { status: res.statusCode, asked: asked.filter(u => u.includes('/did/nostr/')), pubkey };
}

describe('did:nostr resolver setting (#665)', () => {
  it('asks the configured resolver, and only that one', async (t) => {
    const { status, asked, pubkey } = await signIn(t, { publishedAt: CUSTOM, didNostrResolver: CUSTOM });
    assert.strictEqual(status, 200);
    assert.deepStrictEqual(asked, [`${CUSTOM}/${pubkey}.json`]);
  });

  it('accepts a trailing slash', async (t) => {
    const { status } = await signIn(t, { publishedAt: CUSTOM, didNostrResolver: `${CUSTOM}/` });
    assert.strictEqual(status, 200);
  });

  it('asks nostr.social when nothing is set', async (t) => {
    const { status, asked, pubkey } = await signIn(t, { publishedAt: DEFAULT, didNostrResolver: null });
    assert.strictEqual(status, 200);
    assert.deepStrictEqual(asked, [`${DEFAULT}/${pubkey}.json`]);
  });

  it('does not take the resolver\'s word for a WebID that does not link back', async (t) => {
    const { status } = await signIn(t, { publishedAt: CUSTOM, didNostrResolver: CUSTOM, linksBack: false });
    assert.strictEqual(status, 403);
  });
});
