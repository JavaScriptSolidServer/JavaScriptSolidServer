import * as storage from '../storage/filesystem.js';
import { reserveQuota, updateQuotaUsage } from '../storage/quota.js';
import { getAllHeaders, getNotFoundHeaders } from '../ldp/headers.js';
import { generateContainerJsonLd, serializeJsonLd, containerEtag } from '../ldp/container.js';
import { isContainer, getContentType, isRdfContentType, getEffectiveUrlPath, safeJsonParse, getPodName } from '../utils/url.js';
import { parsePatch, applyPatch } from '../patch/quads.js';
import {
  selectContentType,
  canAcceptInput,
  toJsonLd,
  fromJsonLd,
  RDF_TYPES,
  getVaryHeader
} from '../rdf/conneg.js';
import { emitChange } from '../notifications/events.js';
import { checkIfMatch, checkIfNoneMatchForGet, checkIfNoneMatchForWrite } from '../utils/conditional.js';
import { generateDatabrowserHtml, generateModuleDatabrowserHtml, shouldServeMashlib, DATA_ISLAND_MAX_BYTES } from '../mashlib/index.js';
import { turtleToJsonLd, jsonLdToQuads, quadsToJsonLd } from '../rdf/turtle.js';
import { parseAcl, grantsAccess } from '../wac/parser.js';

// Shared by the PUT and PATCH guards for .acl resources (#631).
const ACL_GRANTS_NOTHING = 'ACL document has no authorization that grants a mode to an agent, agent class or group; refusing to store it, as it would grant nobody access.';

/**
 * Live reload script - injected into HTML when --live-reload is enabled
 */
const LIVE_RELOAD_SCRIPT = `<script>(function(){var ws=new WebSocket((location.protocol==='https:'?'wss:':'ws:')+'//' +location.host+'/.notifications');ws.onopen=function(){ws.send('sub '+location.href)};ws.onmessage=function(e){if(e.data.startsWith('pub '))location.reload()};ws.onclose=function(){setTimeout(function(){location.reload()},1000)}})();</script>`;

// Cache-Control for RDF data responses: let clients keep the body but force
// revalidation via ETag on every use. This prevents stale bodies from leaking
// across auth-state changes (WAC) and closes the mashlib render-race window
// where a cached data variant was served on top-level navigation (#315).
const RDF_CACHE_CONTROL = 'private, no-cache, must-revalidate';

// Detects when the request's Accept header explicitly names a JSON
// media type. Used by the container/index.html branches of GET and HEAD
// to decide whether to surface the embedded JSON-LD data island —
// without this guard, selectContentType's `*/*` arm would divert plain
// browser requests into the RDF branch (#409). Hoisted so GET and HEAD
// can't drift apart silently.
const EXPLICIT_JSON_RE = /\b(application\/ld\+json|application\/json)\b/i;

/**
 * Inject live reload script into HTML content
 */
function injectLiveReload(content) {
  const html = content.toString();
  // Inject before </body> or at end
  if (html.includes('</body>')) {
    return Buffer.from(html.replace('</body>', LIVE_RELOAD_SCRIPT + '</body>'));
  }
  return Buffer.from(html + LIVE_RELOAD_SCRIPT);
}

/**
 * Get the storage path and resource URL for a request
 * In subdomain mode, storage path includes pod name, URL uses subdomain
 */
function getRequestPaths(request) {
  const urlPath = request.url.split('?')[0];
  // Storage path - includes pod name in subdomain mode
  const storagePath = getEffectiveUrlPath(request);
  // Resource URL - uses the actual request hostname (subdomain in subdomain mode)
  const resourceUrl = `${request.protocol}://${request.hostname}${urlPath}`;
  return { urlPath, storagePath, resourceUrl };
}

/**
 * Parse HTTP Range header
 * @param {string} rangeHeader - The Range header value (e.g., "bytes=0-1023")
 * @param {number} fileSize - Total file size in bytes
 * @returns {{ start: number, end: number } | null}
 */
function parseRangeHeader(rangeHeader, fileSize) {
  if (!rangeHeader || !rangeHeader.startsWith('bytes=')) {
    return null;
  }

  const range = rangeHeader.slice(6); // Remove 'bytes='

  // Multi-range requests (e.g., "0-100,200-300") are not supported
  // Per RFC 7233, ignore Range header and serve full content instead of 416
  if (range.includes(',')) {
    return null;
  }

  const parts = range.split('-');

  if (parts.length !== 2) {
    return null;
  }

  let start, end;

  if (parts[0] === '') {
    // Suffix range: bytes=-500 (last 500 bytes)
    const suffix = parseInt(parts[1], 10);
    if (isNaN(suffix) || suffix <= 0) return null;
    start = Math.max(0, fileSize - suffix);
    end = fileSize - 1;
  } else if (parts[1] === '') {
    // Open-ended range: bytes=1024- (from 1024 to end)
    start = parseInt(parts[0], 10);
    if (isNaN(start) || start < 0) return null;
    end = fileSize - 1;
  } else {
    // Normal range: bytes=0-1023
    start = parseInt(parts[0], 10);
    end = parseInt(parts[1], 10);
    if (isNaN(start) || isNaN(end) || start < 0 || end < start) return null;
  }

  // Clamp end to file size
  if (end >= fileSize) {
    end = fileSize - 1;
  }

  // Check if range is satisfiable
  if (start > end || start >= fileSize) {
    return null;
  }

  return { start, end };
}

/**
 * Compute a content-type-aware ETag. When mashlib will wrap an RDF
 * resource in HTML, the response body differs from the raw resource,
 * so the ETag must differ too — otherwise browsers confuse cached
 * JSON-LD with the HTML variant despite Vary: Accept (#456).
 */
function getMashlibEtag(request, stats, storagePath) {
  const storedType = stats.isDirectory ? 'application/ld+json' : getContentType(storagePath);
  const willServeMashlib =
    shouldServeMashlib(request, request.mashlibEnabled, storedType);
  const effectiveEtag = willServeMashlib
    ? stats.etag.replace(/"$/, '-html"')
    : stats.etag;
  return { willServeMashlib, effectiveEtag };
}

/**
 * The tag GET gives a folder: its index.html's when there is one, otherwise
 * its listing's (#318).
 */
async function folderEtag(storagePath) {
  const indexPath = storagePath.endsWith('/') ? `${storagePath}index.html` : `${storagePath}/index.html`;
  const indexStats = await storage.stat(indexPath);
  if (indexStats) return indexStats.etag;
  return containerEtag(await storage.listContainer(storagePath) || []);
}

/**
 * Handle GET request
 */
export async function handleGet(request, reply) {
  const { urlPath, storagePath, resourceUrl } = getRequestPaths(request);
  const stats = await storage.stat(storagePath);

  if (!stats) {
    const origin = request.headers.origin;
    const connegEnabled = request.connegEnabled || false;
    const headers = getNotFoundHeaders({ resourceUrl, origin, connegEnabled });
    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    return reply.code(404).send({ error: 'Not Found' });
  }

  const { willServeMashlib, effectiveEtag } = getMashlibEtag(request, stats, storagePath);

  // For non-containers, check If-None-Match early using the effective
  // ETag. For containers, defer the check until we know which branch
  // (index.html vs listing vs mashlib) will run — each uses a
  // different ETag source (#456).
  const ifNoneMatch = request.headers['if-none-match'];
  if (ifNoneMatch && !stats.isDirectory) {
    const check = checkIfNoneMatchForGet(ifNoneMatch, effectiveEtag);
    if (!check.ok && check.notModified) {
      reply.header('ETag', effectiveEtag);
      reply.header('Vary', getVaryHeader(request.connegEnabled, request.mashlibEnabled));
      return reply.code(304).send();
    }
  }

  const origin = request.headers.origin;

  // Handle container
  if (stats.isDirectory) {
    const connegEnabled = request.connegEnabled || false;

    // Check for index.html (serves as both profile and container representation)
    const indexPath = storagePath.endsWith('/') ? `${storagePath}index.html` : `${storagePath}/index.html`;
    const indexExists = await storage.exists(indexPath);

    if (indexExists) {
      // Serve index.html (contains JSON-LD structured data)
      const content = await storage.read(indexPath);
      const indexStats = await storage.stat(indexPath);

      // Deferred 304 check for index.html containers (#456)
      const indexEtag = indexStats?.etag || stats.etag;
      if (ifNoneMatch) {
        const check = checkIfNoneMatchForGet(ifNoneMatch, indexEtag);
        if (!check.ok && check.notModified) {
          reply.header('ETag', indexEtag);
          reply.header('Vary', getVaryHeader(connegEnabled, request.mashlibEnabled));
          return reply.code(304).send();
        }
      }

      // Pick the negotiated RDF type using q-aware Accept parsing. The
      // naive `acceptHeader.includes('text/turtle')` we used to do here
      // ignored q-weights — `Accept: application/ld+json, text/turtle;q=0.1`
      // would still pick Turtle even though JSON-LD was preferred (#325).
      const acceptHeader = request.headers.accept || '';
      const negotiated = connegEnabled
        ? selectContentType(acceptHeader, true)
        : null;
      const wantsTurtle = negotiated === RDF_TYPES.TURTLE
        || negotiated === RDF_TYPES.N3
        || negotiated === 'application/n-triples';
      // Only treat as JSON-LD when Accept *explicitly* asks for JSON.
      // selectContentType doesn't recognize text/html or
      // application/xhtml+xml, so for a browser Accept like
      // `text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8`
      // it walks past those unsupported types and lands on `*/*`, which
      // returns JSON-LD — diverting plain browser GETs into the RDF
      // branch and serving the embedded data island instead of the
      // index.html body. Mirrors the HEAD-handler logic below (#409).
      const explicitJson = EXPLICIT_JSON_RE.test(acceptHeader);
      const wantsJsonLd = negotiated === RDF_TYPES.JSON_LD && explicitJson;

      if (wantsTurtle || wantsJsonLd) {
        // Extract JSON-LD from HTML data island
        try {
          const htmlStr = content.toString();
          const jsonLdMatch = htmlStr.match(/<script type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/);
          if (jsonLdMatch) {
            const jsonLd = safeJsonParse(jsonLdMatch[1]);

            if (wantsTurtle) {
              // Convert to Turtle
              const { content: turtleContent } = await fromJsonLd(
                jsonLd,
                'text/turtle',
                resourceUrl,
                true
              );

              const headers = getAllHeaders({
                isContainer: true,
                etag: indexStats?.etag || stats.etag,
                contentType: 'text/turtle',
                origin,
                resourceUrl,
                connegEnabled
              });
              headers['Cache-Control'] = RDF_CACHE_CONTROL;

              Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
              return reply.send(turtleContent);
            } else {
              // Return JSON-LD directly
              const headers = getAllHeaders({
                isContainer: true,
                etag: indexStats?.etag || stats.etag,
                contentType: 'application/ld+json',
                origin,
                resourceUrl,
                connegEnabled
              });
              headers['Cache-Control'] = RDF_CACHE_CONTROL;

              Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
              return reply.send(JSON.stringify(jsonLd, null, 2));
            }
          }
        } catch (err) {
          // Fall through to serve HTML if conversion fails
          console.error('Failed to convert profile to RDF:', err.message);
        }
      }

      const headers = getAllHeaders({
        isContainer: true,
        etag: indexStats?.etag || stats.etag,
        contentType: 'text/html',
        origin,
        resourceUrl,
        connegEnabled
      });

      Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
      // Inject live reload script for index.html
      if (request.liveReloadEnabled) {
        reply.header('Cache-Control', 'no-store');
        reply.removeHeader('ETag');
        return reply.send(injectLiveReload(content));
      }
      return reply.send(content);
    }

    // No index.html, return JSON-LD container listing. Its tag comes from
    // what the listing shows (#318, #359), so read the folder first.
    const entries = await storage.listContainer(storagePath);
    const listingEtag = containerEtag(entries || []);
    const listingViewEtag = willServeMashlib ? listingEtag.replace(/"$/, '-html"') : listingEtag;

    // Deferred 304 check for container listings (#456)
    if (ifNoneMatch) {
      const check = checkIfNoneMatchForGet(ifNoneMatch, listingViewEtag);
      if (!check.ok && check.notModified) {
        reply.header('ETag', listingViewEtag);
        reply.header('Vary', getVaryHeader(connegEnabled, request.mashlibEnabled));
        return reply.code(304).send();
      }
    }

    const jsonLd = generateContainerJsonLd(resourceUrl, entries || []);

    // Check if we should serve Mashlib data browser for containers
    if (shouldServeMashlib(request, request.mashlibEnabled, 'application/ld+json')) {
      // Phase 1 of #7: also embed the container's JSON-LD listing as a
      // data island so consumers that look for `<script
      // type="application/ld+json">` (search-engine rich-results,
      // archival crawlers, future mashlib zero-fetch path) get the data
      // without a second request. Use compact (no-whitespace) form for
      // the embed so we don't burn bytes against DATA_ISLAND_MAX_BYTES
      // on indentation that nothing will ever read.
      const embedJsonLd = JSON.stringify(jsonLd);
      const html = request.mashlibModule
        ? generateModuleDatabrowserHtml(request.mashlibModule, resourceUrl, { embedJsonLd, panes: request.panes })
        : generateDatabrowserHtml(
          resourceUrl,
          request.mashlibCdn ? request.mashlibVersion : null,
          { embedJsonLd, panes: request.panes }
        );
      const headers = getAllHeaders({
        isContainer: true,
        etag: listingViewEtag,
        contentType: 'text/html',
        origin,
        resourceUrl,
        connegEnabled,
        mashlibEnabled: request.mashlibEnabled
      });
      headers['X-Frame-Options'] = 'DENY';
      headers['Content-Security-Policy'] = "frame-ancestors 'none'";
      headers['Cache-Control'] = 'no-store';

      Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
      return reply.type('text/html').send(html);
    }

    // Pick the negotiated RDF type using q-aware Accept parsing (#325).
    const acceptHeader = request.headers.accept || '';
    const negotiated = connegEnabled
      ? selectContentType(acceptHeader, true)
      : null;
    const wantsTurtle = negotiated === RDF_TYPES.TURTLE
      || negotiated === RDF_TYPES.N3
      || negotiated === 'application/n-triples';

    if (wantsTurtle) {
      // Convert container JSON-LD to Turtle
      try {
        const { content: turtleContent } = await fromJsonLd(
          jsonLd,
          'text/turtle',
          resourceUrl,
          true
        );

        const headers = getAllHeaders({
          isContainer: true,
          etag: listingEtag,
          contentType: 'text/turtle',
          origin,
          resourceUrl,
          connegEnabled,
          mashlibEnabled: request.mashlibEnabled
        });
        headers['Cache-Control'] = RDF_CACHE_CONTROL;

        Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
        return reply.send(turtleContent);
      } catch (err) {
        // Fall through to JSON-LD if conversion fails
        console.error('Failed to convert container to Turtle:', err.message);
      }
    }

    const headers = getAllHeaders({
      isContainer: true,
      etag: listingEtag,
      contentType: 'application/ld+json',
      origin,
      resourceUrl,
      connegEnabled,
      mashlibEnabled: request.mashlibEnabled
    });
    headers['Cache-Control'] = RDF_CACHE_CONTROL;

    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    return reply.send(serializeJsonLd(jsonLd));
  }

  // Handle resource
  const storedContentType = getContentType(storagePath);
  const connegEnabled = request.connegEnabled || false;

  // Check if we should serve Mashlib data browser
  // Only for RDF resources when Accept: text/html is requested
  if (shouldServeMashlib(request, request.mashlibEnabled, storedContentType)) {
    // #7 / #344: embed the resource as a JSON-LD data island so
    // non-mashlib consumers (search-engine rich-results, archival
    // crawlers) get the data without a second request, and so the
    // shape is uniform regardless of the URL extension.
    //
    // JSS stores all RDF as JSON-LD on disk (PUT converts Turtle/N3
    // before write — see the conneg branch in handlePut), so for
    // `.ttl` / `.n3` URLs the bytes on disk are usually already
    // JSON-LD. Try JSON parse first; only fall back to a Turtle parse
    // when that fails (covers files placed on the filesystem
    // out-of-band in their native format).
    //
    // Cap-aware short-circuit: skip the read entirely when the file
    // is already over the embed cap. The island would be dropped
    // anyway, and large RDF resources would otherwise load into
    // memory on every HTML navigation. Other formats (rdf+xml, etc.)
    // are not handled — the wrapper still loads and mashlib
    // XHR-fetches them as before.
    const islandConvertible =
      storedContentType === RDF_TYPES.JSON_LD ||
      storedContentType === RDF_TYPES.TURTLE ||
      storedContentType === RDF_TYPES.N3;
    let embedJsonLd;
    if (islandConvertible && stats.size <= DATA_ISLAND_MAX_BYTES) {
      const buf = await storage.read(storagePath);
      if (buf) {
        if (storedContentType === RDF_TYPES.JSON_LD) {
          // Pass the Buffer through. dataIsland() decodes once when
          // it needs to; we don't pre-validate or pre-decode here.
          embedJsonLd = buf;
        } else {
          // Turtle / N3 URL. JSS stores everything as JSON-LD on
          // disk (PUT converts), so try JSON parse first and pass
          // the *decoded text* through (avoids a second decode
          // inside dataIsland's String() coercion). Fall back to a
          // Turtle parse for files placed on the filesystem
          // out-of-band in their native format.
          const text = buf.toString('utf8');
          try {
            JSON.parse(text);
            embedJsonLd = text;
          } catch {
            try {
              const jsonLd = await turtleToJsonLd(text, resourceUrl);
              embedJsonLd = JSON.stringify(jsonLd);
            } catch {
              // Both parses failed → drop the island. The wrapper
              // still renders and mashlib XHR-fetches the original.
            }
          }
        }
      }
    }
    const html = request.mashlibModule
      ? generateModuleDatabrowserHtml(request.mashlibModule, resourceUrl, { embedJsonLd, panes: request.panes })
      : generateDatabrowserHtml(
        resourceUrl,
        request.mashlibCdn ? request.mashlibVersion : null,
        { embedJsonLd, panes: request.panes }
      );
    const headers = getAllHeaders({
      isContainer: false,
      etag: effectiveEtag,
      contentType: 'text/html',
      origin,
      resourceUrl,
      connegEnabled,
      mashlibEnabled: request.mashlibEnabled
    });
    headers['X-Frame-Options'] = 'DENY';
    headers['Content-Security-Policy'] = "frame-ancestors 'none'";
    // Don't cache the HTML wrapper - always negotiate fresh
    headers['Cache-Control'] = 'no-store';

    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    return reply.type('text/html').send(html);
  }

  // Handle Range requests for media files (video, audio, etc.)
  // RFC 9110 §13.1.5: files have no Last-Modified validator, so only a
  // matching strong ETag permits a conditional resume.
  const ifRange = request.headers['if-range'];
  const rangeHeader = ifRange === undefined || (ifRange.startsWith('"') && ifRange === stats.etag)
    ? request.headers.range
    : undefined;
  if (rangeHeader && !isRdfContentType(storedContentType)) {
    const range = parseRangeHeader(rangeHeader, stats.size);

    if (range) {
      const { start, end } = range;
      const chunkSize = end - start + 1;

      const headers = getAllHeaders({
        isContainer: false,
        etag: stats.etag,
        contentType: storedContentType,
        origin,
        resourceUrl,
        connegEnabled
      });
      headers['Content-Range'] = `bytes ${start}-${end}/${stats.size}`;
      headers['Content-Length'] = chunkSize;

      Object.entries(headers).forEach(([k, v]) => reply.header(k, v));

      const streamResult = storage.createReadStream(storagePath, { start, end });
      if (!streamResult) {
        return reply.code(500).send({ error: 'Stream error' });
      }

      // Handle stream errors that occur during response
      streamResult.stream.on('error', (err) => {
        console.error('Stream error during range response:', err.message);
      });

      return reply.code(206).send(streamResult.stream);
    }
    // If range is null (unsupported format or multi-range), fall through to serve full content
  }

  const content = await storage.read(storagePath);
  if (content === null) {
    return reply.code(500).send({ error: 'Read error' });
  }

  // Content negotiation for RDF resources (including HTML with JSON-LD data islands)
  if (connegEnabled) {
    const contentStr = content.toString();
    const acceptHeader = request.headers.accept || '';
    // Serve Turtle if: URL ends with .ttl OR Accept's q-weighted top
    // RDF type is Turtle/N3 (#325 — naive substring matching ignored
    // q-weights and would pick Turtle whenever it appeared in Accept).
    const negotiated = selectContentType(acceptHeader, true);
    const wantsTurtle = urlPath.endsWith('.ttl')
      || negotiated === RDF_TYPES.TURTLE
      || negotiated === RDF_TYPES.N3
      || negotiated === 'application/n-triples';

    // Check if this is HTML with JSON-LD data island
    const isHtmlWithDataIsland = contentStr.trimStart().startsWith('<!DOCTYPE') ||
                                  contentStr.trimStart().startsWith('<html');

    if (isHtmlWithDataIsland && wantsTurtle) {
      // Extract JSON-LD from HTML data island and convert to Turtle
      try {
        const jsonLdMatch = contentStr.match(/<script\s+type=["']application\/ld\+json["']\s*>([\s\S]*?)<\/script>/i);
        if (jsonLdMatch) {
          const jsonLd = safeJsonParse(jsonLdMatch[1]);
          const { content: turtleContent } = await fromJsonLd(jsonLd, 'text/turtle', resourceUrl, true);

          const headers = getAllHeaders({
            isContainer: false,
            etag: stats.etag,
            contentType: 'text/turtle',
            origin,
            resourceUrl,
            connegEnabled,
            mashlibEnabled: request.mashlibEnabled
          });
          headers['Cache-Control'] = RDF_CACHE_CONTROL;

          Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
          return reply.send(turtleContent);
        }
      } catch (err) {
        // Fall through to serve HTML if conversion fails
        console.error('Failed to convert HTML data island to Turtle:', err.message);
      }
    } else if (isRdfContentType(storedContentType)) {
      // Plain JSON-LD file
      try {
        const jsonLd = safeJsonParse(contentStr);
        // Use Turtle if URL ends with .ttl, otherwise use Accept header preference
        const targetType = wantsTurtle ? 'text/turtle' : selectContentType(acceptHeader, connegEnabled);
        const { content: outputContent, contentType: outputType } = await fromJsonLd(
          jsonLd,
          targetType,
          resourceUrl,
          connegEnabled
        );

        const headers = getAllHeaders({
          isContainer: false,
          etag: stats.etag,
          contentType: outputType,
          origin,
          resourceUrl,
          connegEnabled,
          mashlibEnabled: request.mashlibEnabled
        });
        headers['Cache-Control'] = RDF_CACHE_CONTROL;

        Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
        return reply.send(outputContent);
      } catch (e) {
        // If not valid JSON-LD, serve as-is
      }
    }
  }

  // Serve content as-is (no conneg or non-RDF resource)
  // For extensionless files (like profile/card), detect HTML by content
  let actualContentType = storedContentType;
  if (storedContentType === 'application/octet-stream') {
    const contentStr = content.toString().trimStart();
    if (contentStr.startsWith('<!DOCTYPE') || contentStr.startsWith('<html')) {
      actualContentType = 'text/html';
    }
  }

  const headers = getAllHeaders({
    isContainer: false,
    etag: stats.etag,
    contentType: actualContentType,
    origin,
    resourceUrl,
    connegEnabled,
    mashlibEnabled: request.mashlibEnabled
  });
  if (isRdfContentType(actualContentType)) {
    headers['Cache-Control'] = RDF_CACHE_CONTROL;
  }

  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));

  // Inject live reload script into HTML (disable caching since content is modified)
  if (actualContentType === 'text/html' && request.liveReloadEnabled) {
    reply.header('Cache-Control', 'no-store');
    reply.removeHeader('ETag');
    return reply.send(injectLiveReload(content));
  }
  return reply.send(content);
}

// Cap on how many bytes HEAD will FULLY read to decide a content type.
// GET reads the whole file regardless (it has to send the body anyway),
// but a HEAD on a multi-GB file must not slurp it into memory just to
// report a header. Above the cap, HEAD degrades gracefully per-case
// (see negotiateHeadFileContentType) instead of reading. Bounded
// first-bytes sniffs (HEAD_SNIFF_CHUNK_BYTES via a ranged read) are
// allowed at ANY size — they cost O(1).
const HEAD_FULL_READ_MAX_BYTES = 1024 * 1024;
const HEAD_SNIFF_CHUNK_BYTES = 1024;

// Read the first `bytes` of a file via a ranged stream — O(1) cost
// regardless of file size. Used by HEAD to run GET's "does it look
// like HTML?" sniffs without reading whole files.
function readFirstBytes(storagePath, bytes) {
  return new Promise((resolve) => {
    const result = storage.createReadStream(storagePath, { start: 0, end: bytes - 1 });
    if (!result) return resolve(null);
    const chunks = [];
    result.stream.on('data', (c) => chunks.push(c));
    result.stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    result.stream.on('error', () => resolve(null));
  });
}

/**
 * Mirror handleGet's content-type decision for a FILE so HEAD emits the
 * same Content-Type a GET with the same Accept header would (#552 —
 * RFC 9110 §9.3.2: HEAD should send the same header fields as GET).
 *
 * GET's decision depends on file CONTENT in three places — the
 * HTML-data-island sniff, the JSON-parse-success gate before conneg
 * conversion, and the extensionless-file HTML sniff — so this may read
 * the file, but only when the stored type makes content relevant and
 * the file is within HEAD_FULL_READ_MAX_BYTES.
 *
 * Returns `{ contentType, converted }`. `converted: true` means GET
 * would RE-SERIALIZE the body (Turtle conversion, or JSON-LD
 * re-serialization through fromJsonLd) — its Content-Length would NOT
 * be the on-disk size, so HEAD must omit Content-Length rather than
 * claim stats.size for a body GET never sends. The extensionless HTML
 * sniff only relabels the bytes (served as-is), so it is NOT a
 * conversion.
 *
 * Large files (> HEAD_FULL_READ_MAX_BYTES) degrade per-case instead of
 * being read in full:
 *   - RDF-stored: return the negotiated type WITHOUT the parse gate
 *     (optimistic). The gate only mirrors GET's corrupt-file fallback;
 *     a corrupt >1 MiB RDF document is far rarer than a valid one, so
 *     optimism keeps parity for the common case and confines the
 *     divergence to that corner.
 *   - HTML-looking content (any stored type) + Turtle-preferring
 *     Accept: stay at the stored type (conservative) — the data
 *     island can sit anywhere in the file, so its presence can't be
 *     checked without the full read this cap exists to avoid.
 *   - Extensionless: the HTML sniff only needs the first bytes, so it
 *     runs at ANY size via a bounded ranged read.
 *
 * Known residual divergences (deliberate, all need unusual documents):
 * a parseable-but-unconvertible document (GET's fromJsonLd fails after
 * JSON.parse succeeds → GET falls back to raw bytes), a corrupt
 * >1 MiB RDF file (optimistic path above), and a >1 MiB HTML-looking
 * file carrying a data island (conservative path above).
 */
async function negotiateHeadFileContentType({ storagePath, urlPath, stats, acceptHeader, connegEnabled }) {
  const storedContentType = getContentType(storagePath);
  const fitsFullRead = stats.size <= HEAD_FULL_READ_MAX_BYTES;

  if (connegEnabled) {
    // Same negotiation as handleGet's file branch (#325 q-aware).
    const negotiated = selectContentType(acceptHeader, true);
    const wantsTurtle = urlPath.endsWith('.ttl')
      || negotiated === RDF_TYPES.TURTLE
      || negotiated === RDF_TYPES.N3
      || negotiated === 'application/n-triples';

    if (isRdfContentType(storedContentType)) {
      const targetType = wantsTurtle ? 'text/turtle' : selectContentType(acceptHeader, connegEnabled);
      if (!fitsFullRead) {
        // Optimistic large-file path — see docstring.
        return { contentType: targetType, converted: true };
      }
      const content = await storage.read(storagePath);
      if (content !== null) {
        try {
          JSON.parse(content.toString()); // GET only converts when the body parses
          return { contentType: targetType, converted: true };
        } catch { /* not valid JSON-LD → GET serves as-is; fall through */ }
      }
      return { contentType: storedContentType, converted: false };
    }

    // GET's data-island branch is gated on CONTENT ONLY — any file
    // whose body starts with <!DOCTYPE/<html gets the island→Turtle
    // conversion, regardless of stored type (.html, extensionless,
    // .xhtml, …). Mirror that: a 1 KiB ranged sniff decides HTML-ness
    // for O(1) cost on any file, and only HTML-looking content pays
    // the full read for the island check.
    if (wantsTurtle && fitsFullRead) {
      const head = await readFirstBytes(storagePath, HEAD_SNIFF_CHUNK_BYTES);
      const headTrimmed = head === null ? '' : head.trimStart();
      let looksHtml = headTrimmed.startsWith('<!DOCTYPE') || headTrimmed.startsWith('<html');
      let contentStr = null;
      if (!looksHtml && head !== null && headTrimmed === '' && stats.size > HEAD_SNIFF_CHUNK_BYTES) {
        // The chunk was entirely whitespace and the file continues past
        // it — GET trims the FULL body, so the HTML marker may sit
        // beyond the chunk. The file already fits the full-read budget;
        // read it and decide exactly like GET does.
        const content = await storage.read(storagePath);
        if (content !== null) {
          contentStr = content.toString();
          const trimmed = contentStr.trimStart();
          looksHtml = trimmed.startsWith('<!DOCTYPE') || trimmed.startsWith('<html');
        }
      }
      if (looksHtml) {
        // GET converts an HTML data island to Turtle only when the
        // island exists AND its JSON parses; otherwise it serves the
        // document as-is.
        if (contentStr === null) {
          const content = await storage.read(storagePath);
          contentStr = content === null ? null : content.toString();
        }
        if (contentStr !== null) {
          const jsonLdMatch = contentStr.match(/<script\s+type=["']application\/ld\+json["']\s*>([\s\S]*?)<\/script>/i);
          if (jsonLdMatch) {
            try {
              JSON.parse(jsonLdMatch[1]);
              return { contentType: 'text/turtle', converted: true };
            } catch { /* unparseable island → GET serves as-is; fall through */ }
          }
        }
      }
      // No island conversion → fall through to the as-is path below
      // (HTML-looking extensionless files still get the relabel sniff).
    }
  }

  // As-is path: GET sniffs extensionless files for HTML by content.
  // Only the first bytes matter, so the sniff runs at any file size
  // via a bounded ranged read. Relabel only — no conversion.
  if (storedContentType === 'application/octet-stream') {
    const head = await readFirstBytes(storagePath, HEAD_SNIFF_CHUNK_BYTES);
    if (head !== null) {
      const t = head.trimStart();
      if (t.startsWith('<!DOCTYPE') || t.startsWith('<html')) {
        return { contentType: 'text/html', converted: false };
      }
    }
  }
  return { contentType: storedContentType, converted: false };
}

/**
 * Handle HEAD request
 */
export async function handleHead(request, reply) {
  const { urlPath, storagePath, resourceUrl } = getRequestPaths(request);
  const stats = await storage.stat(storagePath);

  if (!stats) {
    const origin = request.headers.origin;
    const connegEnabled = request.connegEnabled || false;
    const headers = getNotFoundHeaders({ resourceUrl, origin, connegEnabled });
    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    return reply.code(404).send();
  }

  const origin = request.headers.origin;
  const connegEnabled = request.connegEnabled || false;
  let contentType;
  let headEtag = stats.etag;
  let isMashlibResponse = false;

  if (stats.isDirectory) {
    const indexPath = storagePath.endsWith('/') ? `${storagePath}index.html` : `${storagePath}/index.html`;
    const indexExists = await storage.exists(indexPath);
    const acceptHeader = request.headers.accept || '';

    if (connegEnabled) {
      // HEAD must mirror what GET would emit; otherwise client caches and
      // RDF-aware tooling key off a content-type that doesn't match the
      // body they'll see on the next GET (#325). Use q-aware Accept
      // parsing for both the index.html and listing branches.
      const negotiated = selectContentType(acceptHeader, true);
      const wantsTurtle = negotiated === RDF_TYPES.TURTLE
        || negotiated === RDF_TYPES.N3
        || negotiated === 'application/n-triples';
      const wantsJsonLd = negotiated === RDF_TYPES.JSON_LD;

      if (wantsTurtle) {
        contentType = 'text/turtle';
      } else if (wantsJsonLd) {
        const explicitJson = EXPLICIT_JSON_RE.test(acceptHeader);
        contentType = (indexExists && !explicitJson) ? 'text/html' : 'application/ld+json';
      } else {
        contentType = indexExists ? 'text/html' : 'application/ld+json';
      }
    } else if (indexExists) {
      contentType = 'text/html';
    } else {
      contentType = 'application/ld+json';
    }

    if (indexExists) {
      // Mirror GET: containers with index.html use the index file's ETag
      const indexStats = await storage.stat(indexPath);
      headEtag = indexStats?.etag || stats.etag;
    } else {
      // Mirror GET: the listing's tag comes from what it shows (#318, #359)
      headEtag = containerEtag(await storage.listContainer(storagePath) || []);
      if (shouldServeMashlib(request, request.mashlibEnabled, 'application/ld+json')) {
        // Container listing via mashlib — suffix the ETag (#456)
        headEtag = headEtag.replace(/"$/, '-html"');
        contentType = 'text/html';
        isMashlibResponse = true;
      }
    }
  } else {
    const { willServeMashlib, effectiveEtag } = getMashlibEtag(request, stats, storagePath);
    headEtag = effectiveEtag;
    isMashlibResponse = willServeMashlib;
    // contentType for files is negotiated AFTER the If-None-Match check
    // below — negotiation may read the file (#552), and GET 304s files
    // before any read, so HEAD must not pay I/O a 304 will discard.
  }

  // Check If-None-Match using the final ETag (#456)
  const ifNoneMatch = request.headers['if-none-match'];
  if (ifNoneMatch) {
    const check = checkIfNoneMatchForGet(ifNoneMatch, headEtag);
    if (!check.ok && check.notModified) {
      reply.header('ETag', headEtag);
      reply.header('Vary', getVaryHeader(connegEnabled, request.mashlibEnabled));
      return reply.code(304).send();
    }
  }

  let negotiationConverted = false;
  if (!stats.isDirectory) {
    // Mirror GET's content-type for files — including the negotiated
    // Turtle/JSON-LD forms and the extensionless HTML sniff — so HEAD
    // and GET agree (#552, RFC 9110 §9.3.2).
    if (isMashlibResponse) {
      contentType = 'text/html';
    } else {
      const negotiation = await negotiateHeadFileContentType({
        storagePath,
        urlPath,
        stats,
        acceptHeader: request.headers.accept || '',
        connegEnabled,
      });
      contentType = negotiation.contentType;
      negotiationConverted = negotiation.converted;
    }
  }

  const headers = getAllHeaders({
    isContainer: stats.isDirectory,
    etag: headEtag,
    contentType,
    origin,
    resourceUrl,
    connegEnabled,
    mashlibEnabled: request.mashlibEnabled
  });

  // Mirror GET's Cache-Control for RDF responses (#552 header parity).
  // GET applies RDF_CACHE_CONTROL uniformly wherever the response
  // content type is RDF — container listings (Turtle/JSON-LD) and
  // files (converted or as-is) alike; HTML responses don't get it.
  if (isRdfContentType(contentType)) {
    headers['Cache-Control'] = RDF_CACHE_CONTROL;
  }

  // Content-Length: only set when the file size matches the response body.
  // Mashlib HTML and containers are dynamically generated, and a
  // conneg-converted body (Turtle / re-serialized JSON-LD, #552) has a
  // different length than the on-disk file — omit rather than lie.
  if (!stats.isDirectory && !isMashlibResponse && !negotiationConverted) {
    headers['Content-Length'] = stats.size;
  }

  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
  return reply.code(200).send();
}

/**
 * Handle PUT request
 */
// Writes to one resource run one at a time. A conditional write (If-Match,
// If-None-Match) is stat → compare → write; two of them racing with the same, still
// valid, ETag would both pass the check and the loser's write would vanish with a 2xx
// (#600). PATCH is read-modify-write and was already serialised this way. So PUT,
// DELETE and PATCH on a path are queued within this process and run under a lock file
// on disk across processes that share the data directory (storage.withLock).
const writeQueues = new Map(); // resolved lock path -> tail promise

async function serialised(storagePath, reply, fn) {
  // Key the queue by the same resolved file the disk lock uses, so two spellings of
  // one resource share a queue as well as a lock.
  const key = storage.lockPathFor(storagePath);
  const previous = writeQueues.get(key) ?? Promise.resolve();
  let release;
  const mine = new Promise((resolve) => { release = resolve; });
  const tail = previous.then(() => mine);
  writeQueues.set(key, tail);
  await previous;
  try {
    return await storage.withLock(storagePath, fn);
  } catch (err) {
    if (err.code === 'ELOCKED') return reply.code(503).header('Retry-After', '1').send({ error: 'Service Unavailable', message: 'The resource is being written by another request; retry shortly' });
    throw err;
  } finally {
    release();
    if (writeQueues.get(key) === tail) writeQueues.delete(key);
  }
}

export async function handlePut(request, reply) {
  // Read-only mode - block all writes
  if (request.config?.readOnly) {
    return reply.code(405).send({ error: 'Method Not Allowed', message: 'Server is in read-only mode' });
  }

  const { urlPath, storagePath, resourceUrl } = getRequestPaths(request);
  const connegEnabled = request.connegEnabled || false;

  // Handle container creation via PUT
  if (isContainer(urlPath)) {
    const stats = await storage.stat(storagePath);
    if (stats?.isDirectory) {
      // If container has index.html and PUT sends HTML, rewrite URL to target the
      // index document and delegate to the standard PUT pipeline. This mirrors GET
      // behavior (line 138) which serves index.html for container URLs, and reuses
      // If-Match/If-None-Match, quota checks, and notification handling.
      const indexPath = storagePath.endsWith('/') ? `${storagePath}index.html` : `${storagePath}/index.html`;
      const contentType = request.headers['content-type'] || '';
      if (contentType.includes('text/html') && await storage.exists(indexPath)) {
        const indexUrl = urlPath.endsWith('/') ? `${urlPath}index.html` : `${urlPath}/index.html`;
        // Fastify request.url is a getter, so proxy it with the rewritten path
        const proxied = Object.create(request, { url: { value: indexUrl } });
        return handlePut(proxied, reply);
      }
      // Container exists but no index routing applies - reject
      return reply.code(409).send({ error: 'Cannot PUT to existing container' });
    }

    // Create the container (and any intermediate containers)
    const success = await storage.createContainer(storagePath);
    if (!success) {
      return reply.code(500).send({ error: 'Failed to create container' });
    }

    const origin = request.headers.origin;
    const headers = getAllHeaders({
      isContainer: true,
      origin,
      connegEnabled
    });
    headers['Location'] = resourceUrl;
    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    emitChange(request.protocol + '://' + request.hostname, urlPath, 'created');
    return reply.code(201).send();
  }

  const contentType = request.headers['content-type'] || '';

  // ACL resources require a JSON-LD payload (application/ld+json or
  // application/json). Round-trip serialization between JSON-LD and
  // Turtle representations has limitations that can cause data loss
  // when a client PUTs Turtle and later requests Turtle.
  // Other RDF resources are unaffected. The guard fires regardless
  // of conneg setting and also when Content-Type is missing.
  const ctMain = contentType.split(';')[0].trim().toLowerCase();
  const isJsonLd = ctMain === 'application/ld+json' || ctMain === 'application/json';
  if (urlPath.endsWith('.acl') && !isJsonLd) {
    reply.header('Accept', 'application/ld+json, application/json');
    reply.header('Accept-Put', 'application/ld+json, application/json');
    return reply.code(415).send({
      error: 'Unsupported Media Type',
      message: 'ACL resources must be sent as application/ld+json or application/json.'
    });
  }

  // An ACL that parses to no authorizations would lock everyone out of the
  // resource (and of the .acl itself, so it couldn't be repaired over HTTP).
  // Refuse it up front instead of storing it. See #631.
  if (urlPath.endsWith('.acl')) {
    let aclDoc = request.body;
    if (Buffer.isBuffer(aclDoc)) aclDoc = aclDoc.toString('utf8');
    if (typeof aclDoc === 'string') {
      try {
        aclDoc = safeJsonParse(aclDoc);
      } catch (e) {
        return reply.code(400).send({ error: 'Bad Request', message: 'ACL body is not valid JSON: ' + e.message });
      }
    }
    if (!grantsAccess(await parseAcl(aclDoc, resourceUrl))) {
      return reply.code(400).send({ error: 'Bad Request', message: ACL_GRANTS_NOTHING });
    }
  }

  // Check if we can accept this input type
  if (!canAcceptInput(contentType, connegEnabled)) {
    const acceptValue = connegEnabled
      ? 'application/ld+json, application/json, text/turtle, text/n3'
      : 'application/ld+json, application/json';
    reply.header('Accept', acceptValue);
    reply.header('Accept-Put', acceptValue);
    return reply.code(415).send({
      error: 'Unsupported Media Type',
      message: connegEnabled
        ? 'Supported types: application/ld+json, application/json, text/turtle, text/n3'
        : 'Supported types: application/ld+json, application/json (enable conneg for Turtle/N3 support)'
    });
  }

  // If-Match on a resource that is not there is 412 whatever happens next. Answer
  // before taking the lock, so that a failed conditional PUT into a container that does
  // not exist yet never creates it (the lock file lives next to the resource). This is
  // consistent under contention: if another writer creates the resource between this
  // probe and the lock, our 412 is the answer this request would have got had it run
  // first, and the client's ETag cannot match a resource it has never seen. The check
  // is repeated under the lock for the ordinary case.
  const ifMatchEarly = request.headers['if-match'];
  if (ifMatchEarly && !await storage.stat(storagePath)) {
    const check = checkIfMatch(ifMatchEarly, null);
    if (!check.ok) return reply.code(check.status).send({ error: check.error });
  }

  // From here on the request holds the resource: the precondition check and the
  // write must not be split by another writer (#600).
  return serialised(storagePath, reply, () => writeResource(request, reply, { storagePath, resourceUrl, contentType, connegEnabled }));
}

async function writeResource(request, reply, { storagePath, resourceUrl, contentType, connegEnabled }) {
  // Check if resource already exists and get current ETag
  const stats = await storage.stat(storagePath);
  const existed = stats !== null;
  const currentEtag = stats?.etag || null;

  // Check If-Match header (for safe updates)
  const ifMatch = request.headers['if-match'];
  if (ifMatch) {
    const check = checkIfMatch(ifMatch, currentEtag);
    if (!check.ok) {
      return reply.code(check.status).send({ error: check.error });
    }
  }

  // Check If-None-Match header (for create-only semantics)
  const ifNoneMatch = request.headers['if-none-match'];
  if (ifNoneMatch) {
    const check = checkIfNoneMatchForWrite(ifNoneMatch, currentEtag);
    if (!check.ok) {
      return reply.code(check.status).send({ error: check.error });
    }
  }

  // Get content from request body
  let content = request.body;

  // Handle raw body for non-JSON content types
  if (Buffer.isBuffer(content)) {
    // Already a buffer, use as-is
  } else if (typeof content === 'string') {
    content = Buffer.from(content);
  } else if (content && typeof content === 'object') {
    content = Buffer.from(JSON.stringify(content));
  } else {
    content = Buffer.from('');
  }

  // Convert Turtle/N3 to JSON-LD if conneg enabled
  const inputType = contentType.split(';')[0].trim().toLowerCase();
  if (connegEnabled && (inputType === RDF_TYPES.TURTLE || inputType === RDF_TYPES.N3)) {
    try {
      const jsonLd = await toJsonLd(content, contentType, resourceUrl, connegEnabled);
      content = Buffer.from(JSON.stringify(jsonLd, null, 2));
    } catch (e) {
      return reply.code(400).send({
        error: 'Bad Request',
        message: 'Invalid Turtle/N3 format: ' + e.message
      });
    }
  }

  // Check storage quota before writing (skip in public mode - no pod structure)
  const podName = request.config?.public ? null : getPodName(request);
  const oldSize = stats?.size || 0;
  const sizeDelta = content.length - oldSize;

  // Atomically reserve the growth before writing so concurrent writers can't
  // both pass the check and overshoot the limit. reserveQuota commits the
  // reservation, so we must release it if the write then fails.
  if (podName && sizeDelta > 0) {
    const { allowed, error } = await reserveQuota(podName, sizeDelta, request.defaultQuota || 0);
    if (!allowed) {
      return reply.code(507).send({ error: 'Insufficient Storage', message: error });
    }
  }

  const success = await storage.write(storagePath, content);
  if (!success) {
    if (podName && sizeDelta > 0) {
      await updateQuotaUsage(podName, -sizeDelta); // release the reservation
    }
    return reply.code(500).send({ error: 'Write failed' });
  }

  // Growth was already recorded by reserveQuota; only a shrink needs recording.
  if (podName && sizeDelta < 0) {
    await updateQuotaUsage(podName, sizeDelta);
  }

  const origin = request.headers.origin;
  const headers = getAllHeaders({ isContainer: false, origin, resourceUrl, connegEnabled, mashlibEnabled: request.mashlibEnabled });
  headers['Location'] = resourceUrl;

  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));

  // Emit change notification for WebSocket subscribers
  if (request.notificationsEnabled) {
    emitChange(resourceUrl);
  }

  return reply.code(existed ? 204 : 201).send();
}

/**
 * Handle DELETE request
 */
export async function handleDelete(request, reply) {
  // Read-only mode - block all writes
  if (request.config?.readOnly) {
    return reply.code(405).send({ error: 'Method Not Allowed', message: 'Server is in read-only mode' });
  }

  const { storagePath, resourceUrl } = getRequestPaths(request);

  const notFound = () => {
    const origin = request.headers.origin;
    const connegEnabled = request.connegEnabled || false;
    const headers = getNotFoundHeaders({ resourceUrl, origin, connegEnabled });
    Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
    return reply.code(404).send({ error: 'Not Found' });
  };

  // A missing resource is 404 before taking the lock, so that a DELETE of nothing
  // never creates the lock's directory. Under contention this is the answer the
  // request would have got had it run first; the stat is repeated under the lock.
  if (!await storage.stat(storagePath)) return notFound();

  // The precondition check and the removal must not be split by another writer (#600).
  return serialised(storagePath, reply, () => removeResource(request, reply, { storagePath, resourceUrl, notFound }));
}

async function removeResource(request, reply, { storagePath, resourceUrl, notFound }) {
  // Stat again under the lock: the resource may have gone while we waited
  const stats = await storage.stat(storagePath);
  if (!stats) return notFound();

  // Check If-Match header (for safe deletes). A folder's tag is the one GET
  // gives it: its index.html's, or its listing's (#318).
  const ifMatch = request.headers['if-match'];
  if (ifMatch) {
    const check = checkIfMatch(ifMatch, stats.isDirectory ? await folderEtag(storagePath) : stats.etag);
    if (!check.ok) {
      return reply.code(check.status).send({ error: check.error });
    }
  }

  // Get file size before deletion for quota update
  const fileSize = stats.size || 0;

  const success = await storage.remove(storagePath);
  if (!success) {
    return reply.code(500).send({ error: 'Delete failed' });
  }

  // Update quota usage (subtract deleted file size)
  const podName = getPodName(request);
  if (podName && fileSize > 0) {
    await updateQuotaUsage(podName, -fileSize);
  }

  const origin = request.headers.origin;
  const headers = getAllHeaders({ isContainer: false, origin, resourceUrl });
  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));

  // Emit change notification for WebSocket subscribers
  if (request.notificationsEnabled) {
    emitChange(resourceUrl);
  }

  return reply.code(204).send();
}

/**
 * Handle OPTIONS request
 */
export async function handleOptions(request, reply) {
  const { urlPath, storagePath, resourceUrl } = getRequestPaths(request);
  const stats = await storage.stat(storagePath);

  const origin = request.headers.origin;
  const connegEnabled = request.connegEnabled || false;
  const headers = getAllHeaders({
    isContainer: stats?.isDirectory || isContainer(urlPath),
    origin,
    resourceUrl,
    connegEnabled
  });

  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));
  return reply.code(204).send();
}

/**
 * PATCH handler: N3 Patch (text/n3) and SPARQL Update (application/sparql-update).
 *
 * The resource is loaded as quads (from its stored JSON-LD, an HTML data
 * island, or raw Turtle), the patch is applied to the quads
 * (src/patch/quads.js), and the result is stored again in the same form.
 * Going through quads instead of editing the JSON-LD tree keeps every
 * predicate and literal intact whatever prefixes the client used.
 */
// PATCH is read-modify-write. Two patches to the same resource at once (two people
// posting in a chat) must not interleave, or one of them is lost and the file can be
// left with the tail of a longer earlier write. Patches to one resource run one at a
// time, through the same queue and lock as PUT and DELETE (see serialised above).
export async function handlePatch(request, reply) {
  const { storagePath } = getRequestPaths(request);
  // As in handlePut: answer If-Match on a missing resource before taking the
  // lock, so a failed PATCH never creates the folder the lock file lives in.
  const ifMatchEarly = request.headers['if-match'];
  if (ifMatchEarly && !await storage.stat(storagePath)) {
    const check = checkIfMatch(ifMatchEarly, null);
    if (!check.ok) return reply.code(check.status).send({ error: check.error });
  }
  return serialised(storagePath, reply, () => applyPatchRequest(request, reply));
}

async function applyPatchRequest(request, reply) {
  // Read-only mode - block all writes
  if (request.config?.readOnly) {
    return reply.code(405).send({ error: 'Method Not Allowed', message: 'Server is in read-only mode' });
  }

  const { urlPath, storagePath, resourceUrl } = getRequestPaths(request);

  // Don't allow PATCH to containers
  if (isContainer(urlPath)) {
    return reply.code(409).send({ error: 'Cannot PATCH containers' });
  }

  // Check content type
  const contentType = request.headers['content-type'] || '';
  const isN3Patch = contentType.includes('text/n3') || contentType.includes('application/n3');
  const isSparqlUpdate = contentType.includes('application/sparql-update');

  if (!isN3Patch && !isSparqlUpdate) {
    return reply.code(415).send({
      error: 'Unsupported Media Type',
      message: 'PATCH requires Content-Type: text/n3 (N3 Patch) or application/sparql-update (SPARQL Update)'
    });
  }

  // Check if resource exists - PATCH can create resources in Solid
  const stats = await storage.stat(storagePath);
  const resourceExists = !!stats;

  // Check If-Match header (for safe updates). On a resource that doesn't
  // exist yet If-Match is false, so the patch must not create it (#687).
  const ifMatch = request.headers['if-match'];
  if (ifMatch) {
    const check = checkIfMatch(ifMatch, resourceExists ? stats.etag : null);
    if (!check.ok) {
      return reply.code(check.status).send({ error: check.error });
    }
  }

  // Check If-None-Match header (If-None-Match: * = only create, never change)
  const ifNoneMatch = request.headers['if-none-match'];
  if (ifNoneMatch) {
    const check = checkIfNoneMatchForWrite(ifNoneMatch, resourceExists ? stats.etag : null);
    if (!check.ok) {
      return reply.code(check.status).send({ error: check.error });
    }
  }

  const patchError = (e) => reply.code(e.status || 400).send({
    error: e.status === 409 ? 'Conflict' : 'Bad Request',
    message: e.message
  });

  // Parse the patch (the authorization hook may already have done so to
  // decide between Append and Write).
  let patch = request.parsedPatch;
  if (!patch) {
    const patchContent = Buffer.isBuffer(request.body) ? request.body.toString() : String(request.body ?? '');
    try {
      patch = parsePatch(patchContent, contentType, resourceUrl);
    } catch (e) {
      return patchError(e);
    }
  }

  // Load the resource as quads, remembering how it is stored.
  let quads = [];
  let storedAs = 'jsonld'; // 'jsonld' | 'turtle'
  let htmlWrapper = null; // HTML data island: { before, after }
  let prefixes = {}; // the document's own prefix map, kept for compaction
  let hadGraph = false; // the document used @graph (or was an array): keep that shape

  if (resourceExists) {
    const existingContent = await storage.read(storagePath);
    if (existingContent === null) {
      return reply.code(500).send({ error: 'Read error' });
    }
    const contentStr = existingContent.toString();
    let document = null;

    if (contentStr.trimStart().startsWith('<!DOCTYPE') || contentStr.trimStart().startsWith('<html')) {
      const jsonLdMatch = contentStr.match(/<script\s+type=["']application\/ld\+json["']\s*>([\s\S]*?)<\/script>/i);
      if (!jsonLdMatch) {
        return reply.code(409).send({ error: 'Conflict', message: 'HTML document does not contain a JSON-LD data island' });
      }
      try {
        document = safeJsonParse(jsonLdMatch[1]);
      } catch (e) {
        return reply.code(409).send({ error: 'Conflict', message: 'HTML data island contains invalid JSON-LD' });
      }
      const jsonLdStart = contentStr.indexOf(jsonLdMatch[0]) + jsonLdMatch[0].indexOf('>') + 1;
      htmlWrapper = { before: contentStr.substring(0, jsonLdStart), after: contentStr.substring(jsonLdStart + jsonLdMatch[1].length) };
    } else {
      try {
        document = safeJsonParse(contentStr);
      } catch (e) {
        // Not JSON: Turtle (or N3) stored as-is is patched as Turtle. Anything
        // else is not RDF and cannot be patched.
        const { Parser } = await import('n3');
        try {
          const parser = new Parser({ baseIRI: resourceUrl });
          quads = parser.parse(contentStr, null, (prefix, iri) => { prefixes[prefix] = iri.value; });
          storedAs = 'turtle';
        } catch (parseErr) {
          return reply.code(409).send({ error: 'Conflict', message: 'Resource is not valid JSON-LD or Turtle and cannot be patched' });
        }
      }
    }

    if (document !== null) {
      if (typeof document !== 'object' || document === null) {
        return reply.code(409).send({ error: 'Conflict', message: 'Resource is not valid JSON-LD and cannot be patched' });
      }
      // jsonLdToQuads walks documents with an @id; spread a @graph into nodes
      // that each carry the document's context.
      const docs = Array.isArray(document) ? document : [document];
      if (Array.isArray(document)) hadGraph = true;
      const nodes = [];
      for (const doc of docs) {
        const context = doc['@context'];
        if (context && typeof context === 'object' && !Array.isArray(context)) {
          for (const [k, v] of Object.entries(context)) if (typeof v === 'string' && k && !k.startsWith('@')) prefixes[k] = v;
        }
        if (Array.isArray(doc['@graph'])) {
          hadGraph = true;
          for (const node of doc['@graph']) nodes.push(context ? { '@context': context, ...node } : node);
        }
        if (doc['@id'] !== undefined || doc.id !== undefined) nodes.push(doc);
      }
      try {
        quads = jsonLdToQuads(nodes, resourceUrl);
      } catch (e) {
        return reply.code(409).send({ error: 'Conflict', message: 'Resource is not valid JSON-LD and cannot be patched' });
      }
    }
  }

  let updatedQuads;
  try {
    updatedQuads = applyPatch(quads, patch);
  } catch (e) {
    return patchError(e);
  }

  // Serialize in the stored form.
  let updatedContent;
  let updatedDocument = null;
  if (storedAs === 'turtle') {
    const { Writer } = await import('n3');
    const writer = new Writer({ prefixes });
    for (const q of updatedQuads) writer.addQuad(q);
    updatedContent = await new Promise((resolve, reject) => writer.end((err, result) => (err ? reject(err) : resolve(result))));
  } else {
    let doc = quadsToJsonLd(updatedQuads, resourceUrl, prefixes);
    if (Array.isArray(doc) || (hadGraph && !Array.isArray(doc['@graph']))) {
      // Several subjects (or a document that was a @graph to begin with): one
      // document with a shared @context and a @graph.
      const list = Array.isArray(doc) ? doc : updatedQuads.length ? [doc] : [];
      const context = list[0]?.['@context'] ?? doc['@context'] ?? {};
      doc = { '@context': context, '@graph': list.map(({ '@context': _, ...node }) => node) };
    }
    updatedDocument = doc;
    const jsonLdStr = JSON.stringify(doc, null, 2);
    updatedContent = htmlWrapper ? htmlWrapper.before + '\n' + jsonLdStr + '\n  ' + htmlWrapper.after : jsonLdStr;
  }

  // A patch must not leave an ACL that grants nobody access (#631).
  if (urlPath.endsWith('.acl') && updatedDocument && !grantsAccess(await parseAcl(updatedDocument, resourceUrl))) {
    return reply.code(409).send({ error: 'Conflict', message: ACL_GRANTS_NOTHING });
  }

  const success = await storage.write(storagePath, Buffer.from(updatedContent));

  if (!success) {
    return reply.code(500).send({ error: 'Write failed' });
  }

  const origin = request.headers.origin;
  const headers = getAllHeaders({ isContainer: false, origin, resourceUrl });
  Object.entries(headers).forEach(([k, v]) => reply.header(k, v));

  // Emit change notification for WebSocket subscribers
  if (request.notificationsEnabled) {
    emitChange(resourceUrl);
  }

  // Return 201 Created if resource was created, 204 No Content if updated
  return reply.code(resourceExists ? 204 : 201).send();
}
