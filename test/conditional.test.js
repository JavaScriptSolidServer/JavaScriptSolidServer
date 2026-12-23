/**
 * Conditional Request Tests
 *
 * Tests If-Match and If-None-Match header support.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import {
  startTestServer,
  stopTestServer,
  request,
  createTestPod,
  assertStatus
} from './helpers.js';

describe('Conditional Requests', () => {
  before(async () => {
    await startTestServer();
    await createTestPod('condtest');
  });

  after(async () => {
    await stopTestServer();
  });

  describe('If-None-Match on GET', () => {
    it('should return 304 Not Modified when ETag matches', async () => {
      // Create a resource
      await request('/condtest/public/etag-test.json', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/value': 1 }),
        auth: 'condtest'
      });

      // Get the ETag
      const res1 = await request('/condtest/public/etag-test.json');
      const etag = res1.headers.get('ETag');
      assert.ok(etag, 'Response should have ETag');

      // Request with matching If-None-Match
      const res2 = await request('/condtest/public/etag-test.json', {
        headers: { 'If-None-Match': etag }
      });
      assertStatus(res2, 304);
    });

    it('should return 200 when ETag does not match', async () => {
      const res = await request('/condtest/public/etag-test.json', {
        headers: { 'If-None-Match': '"different-etag"' }
      });
      assertStatus(res, 200);
    });

    it('should return 304 with If-None-Match: *', async () => {
      const res = await request('/condtest/public/etag-test.json', {
        headers: { 'If-None-Match': '*' }
      });
      assertStatus(res, 304);
    });
  });

  describe('If-Match on PUT', () => {
    it('should succeed when ETag matches', async () => {
      // Create resource
      await request('/condtest/public/match-test.json', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/v': 1 }),
        auth: 'condtest'
      });

      // Get ETag
      const res1 = await request('/condtest/public/match-test.json');
      const etag = res1.headers.get('ETag');

      // Update with matching If-Match
      const res2 = await request('/condtest/public/match-test.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-Match': etag
        },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/v': 2 }),
        auth: 'condtest'
      });
      assertStatus(res2, 204);
    });

    it('should return 412 when ETag does not match', async () => {
      const res = await request('/condtest/public/match-test.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-Match': '"wrong-etag"'
        },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/v': 3 }),
        auth: 'condtest'
      });
      assertStatus(res, 412);
    });

    it('should succeed with If-Match: * on existing resource', async () => {
      const res = await request('/condtest/public/match-test.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-Match': '*'
        },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/v': 4 }),
        auth: 'condtest'
      });
      assertStatus(res, 204);
    });

    it('should return 412 with If-Match: * on non-existent resource', async () => {
      const res = await request('/condtest/public/nonexistent.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-Match': '*'
        },
        body: JSON.stringify({ '@id': '#new' }),
        auth: 'condtest'
      });
      assertStatus(res, 412);
    });
  });

  describe('If-None-Match on PUT', () => {
    it('should succeed with If-None-Match: * on new resource', async () => {
      const res = await request('/condtest/public/create-only.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-None-Match': '*'
        },
        body: JSON.stringify({ '@id': '#new' }),
        auth: 'condtest'
      });
      assertStatus(res, 201);
    });

    it('should return 412 with If-None-Match: * on existing resource', async () => {
      const res = await request('/condtest/public/create-only.json', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/ld+json',
          'If-None-Match': '*'
        },
        body: JSON.stringify({ '@id': '#update' }),
        auth: 'condtest'
      });
      assertStatus(res, 412);
    });
  });

  describe('If-Match on DELETE', () => {
    it('should succeed when ETag matches', async () => {
      // Create resource
      await request('/condtest/public/delete-match.json', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#delete' }),
        auth: 'condtest'
      });

      // Get ETag
      const res1 = await request('/condtest/public/delete-match.json');
      const etag = res1.headers.get('ETag');

      // Delete with matching If-Match
      const res2 = await request('/condtest/public/delete-match.json', {
        method: 'DELETE',
        headers: { 'If-Match': etag },
        auth: 'condtest'
      });
      assertStatus(res2, 204);
    });

    it('should return 412 when ETag does not match', async () => {
      // Create resource
      await request('/condtest/public/delete-nomatch.json', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#delete' }),
        auth: 'condtest'
      });

      const res = await request('/condtest/public/delete-nomatch.json', {
        method: 'DELETE',
        headers: { 'If-Match': '"wrong-etag"' },
        auth: 'condtest'
      });
      assertStatus(res, 412);
    });
  });

  describe('If-Match on PATCH', () => {
    it('should succeed when ETag matches', async () => {
      // Create resource
      await request('/condtest/public/patch-match.json', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#test', 'http://example.org/name': 'Original' }),
        auth: 'condtest'
      });

      // Get ETag
      const res1 = await request('/condtest/public/patch-match.json');
      const etag = res1.headers.get('ETag');

      // Patch with matching If-Match
      const patch = `
        @prefix solid: <http://www.w3.org/ns/solid/terms#>.
        _:patch a solid:InsertDeletePatch;
          solid:inserts { <#test> <http://example.org/updated> "true" }.
      `;
      const res2 = await request('/condtest/public/patch-match.json', {
        method: 'PATCH',
        headers: {
          'Content-Type': 'text/n3',
          'If-Match': etag
        },
        body: patch,
        auth: 'condtest'
      });
      assertStatus(res2, 204);
    });

    it('should return 412 when ETag does not match', async () => {
      const patch = `
        @prefix solid: <http://www.w3.org/ns/solid/terms#>.
        _:patch a solid:InsertDeletePatch;
          solid:inserts { <#test> <http://example.org/bad> "true" }.
      `;
      const res = await request('/condtest/public/patch-match.json', {
        method: 'PATCH',
        headers: {
          'Content-Type': 'text/n3',
          'If-Match': '"wrong-etag"'
        },
        body: patch,
        auth: 'condtest'
      });
      assertStatus(res, 412);
    });
  });

  describe('If-Match on PATCH to a missing resource (#687)', () => {
    const patch = `
      @prefix solid: <http://www.w3.org/ns/solid/terms#>.
      _:patch a solid:InsertDeletePatch;
        solid:inserts { <#a> <http://example.org/b> "c" }.
    `;
    const send = (path, headers = {}) => request(path, {
      method: 'PATCH',
      headers: { 'Content-Type': 'text/n3', ...headers },
      body: patch,
      auth: 'condtest'
    });

    it('should return 412 and not create the resource', async () => {
      const path = '/condtest/public/patch-missing-tag.ttl';
      assertStatus(await send(path, { 'If-Match': '"abc"' }), 412);
      assertStatus(await request(path, { auth: 'condtest' }), 404);
    });

    it('should not create a missing folder either', async () => {
      assertStatus(await send('/condtest/public/patch-newdir/x.ttl', { 'If-Match': '"abc"' }), 412);
      assertStatus(await request('/condtest/public/patch-newdir/', { auth: 'condtest' }), 404);
    });

    it('should return 412 for If-Match: * as well', async () => {
      const path = '/condtest/public/patch-missing-star.ttl';
      assertStatus(await send(path, { 'If-Match': '*' }), 412);
      assertStatus(await request(path, { auth: 'condtest' }), 404);
    });

    it('should still create the resource without If-Match', async () => {
      assertStatus(await send('/condtest/public/patch-missing-none.ttl'), 201);
    });

    it('If-None-Match: * creates a missing resource', async () => {
      assertStatus(await send('/condtest/public/patch-inm-new.ttl', { 'If-None-Match': '*' }), 201);
    });

    it('If-None-Match: * refuses to change an existing resource', async () => {
      const path = '/condtest/public/patch-inm-existing.ttl';
      assertStatus(await send(path), 201);
      assertStatus(await send(path, { 'If-None-Match': '*' }), 412);
    });
  });

  describe('Writes with a view tag (#692)', () => {
    const htmlTag = (etag) => etag.replace(/"$/, '-html"');
    const create = async (path) => {
      await request(path, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/ld+json' },
        body: JSON.stringify({ '@id': '#a', 'http://example.org/v': 1 }),
        auth: 'condtest'
      });
      return (await request(path)).headers.get('ETag');
    };
    const put = (path, headers) => request(path, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/ld+json', ...headers },
      body: JSON.stringify({ '@id': '#a', 'http://example.org/v': 2 }),
      auth: 'condtest'
    });

    it('PUT with the -html tag of the current resource succeeds', async () => {
      const path = '/condtest/public/view-put.json';
      const etag = await create(path);
      assertStatus(await put(path, { 'If-Match': htmlTag(etag) }), 204);
    });

    it('PUT with the -html tag of an old version is refused', async () => {
      const path = '/condtest/public/view-put-old.json';
      const etag = await create(path);
      await put(path, {});
      assertStatus(await put(path, { 'If-Match': htmlTag(etag) }), 412);
    });

    it('PATCH with the -html tag succeeds', async () => {
      const path = '/condtest/public/view-patch.json';
      const etag = await create(path);
      const res = await request(path, {
        method: 'PATCH',
        headers: { 'Content-Type': 'text/n3', 'If-Match': htmlTag(etag) },
        body: `@prefix solid: <http://www.w3.org/ns/solid/terms#>.
          _:p a solid:InsertDeletePatch; solid:inserts { <#a> <http://example.org/w> "x" }.`,
        auth: 'condtest'
      });
      assertStatus(res, 204);
    });

    it('DELETE with the -html tag succeeds', async () => {
      const path = '/condtest/public/view-delete.json';
      const etag = await create(path);
      const res = await request(path, { method: 'DELETE', headers: { 'If-Match': htmlTag(etag) }, auth: 'condtest' });
      assert.ok(res.status >= 200 && res.status < 300, `expected 2xx, got ${res.status}`);
    });

    it('If-None-Match on PUT with the -html tag of the current resource is refused', async () => {
      const path = '/condtest/public/view-inm.json';
      const etag = await create(path);
      assertStatus(await put(path, { 'If-None-Match': htmlTag(etag) }), 412);
    });

    it('GET still compares the exact tag: the -html tag does not give a 304 for JSON-LD', async () => {
      const path = '/condtest/public/view-get.json';
      const etag = await create(path);
      assertStatus(await request(path, { headers: { 'If-None-Match': htmlTag(etag) } }), 200);
    });

    it('a weak copy of the current tag is accepted on writes (#688)', async () => {
      const path = '/condtest/public/view-weak.json';
      const etag = await create(path);
      assertStatus(await put(path, { 'If-Match': `W/${etag}` }), 204);
    });
  });
});
