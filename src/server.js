import Fastify from 'fastify';
import sjson from 'secure-json-parse';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import { readFile } from 'fs/promises';
import { readFileSync } from 'fs';
import { normalizePanes, PANE_LOADER_PATH } from './mashlib/index.js';
import { STATUS_CODES } from 'node:http';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { handleGet, handleHead, handlePut, handleDelete, handleOptions, handlePatch } from './handlers/resource.js';
import { parsePatch, isInsertOnly } from './patch/quads.js';
import { handlePost, handleCreatePod, createPodStructure } from './handlers/container.js';
import * as storage from './storage/filesystem.js';
import { getCorsHeaders } from './ldp/headers.js';
import { authorize, handleUnauthorized, buildResourceUrl } from './auth/middleware.js';
import { notificationsPlugin } from './notifications/index.js';
import { startFileWatcher } from './notifications/events.js';
import { idpPlugin } from './idp/index.js';
// well-known-did-nostr is loaded lazily inside the idpEnabled branch
// below so non-IdP deployments don't pull in the IdP accounts module
// (bcryptjs etc.) just to register Fastify routes. The same lazy-load
// pattern is used in src/auth/nostr.js for the NIP-98 verifier.
import { isGitRequest, isGitWriteOperation, handleGit, setGitCorsHeaders } from './handlers/git.js';
import { handleCorsProxy, isCorsProxyRequest, setProxyCorsHeaders } from './handlers/cors-proxy.js';
import { AccessMode } from './wac/parser.js';
import { registerNostrRelay } from './nostr/relay.js';
import { createPayHandler, isPayRequest } from './handlers/pay.js';
import { activityPubPlugin, getActorHandler } from './ap/index.js';
import { defaults, parseSize, parseRateLimit, parseTrustProxy } from './config.js';
import { remoteStoragePlugin } from './remotestorage.js';
import { dbPlugin } from './db/index.js';
import { mcpPlugin } from './mcp/index.js';
import { webrtcPlugin } from './webrtc/index.js';
import { tunnelPlugin } from './tunnel/index.js';
import { terminalPlugin } from './terminal/index.js';
import { registerErrorHandler } from './utils/error-handler.js';
import { findForbiddenDotfile } from './utils/dotfiles.js';
import { seedServerRoot } from './ui/server-root.js';
import { assertProvisionKeysCompatible } from './keys/provision.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

/**
 * The bare hostname in a configured host, host:port or URL, as URL parsing
 * writes it, or null.
 */
function hostnameOf(value) {
  if (!value) return null;
  try {
    return new URL(/^https?:\/\//i.test(value) ? value : `http://${value}`).hostname;
  } catch {
    return null;
  }
}

/**
 * Create and configure Fastify server
 * @param {object} options - Server options
 * @param {boolean} options.logger - Enable logging (default true)
 * @param {boolean} options.conneg - Enable content negotiation for RDF (default false)
 * @param {boolean} options.notifications - Enable WebSocket notifications (default false)
 * @param {boolean} options.idp - Enable built-in Identity Provider (default false)
 * @param {string} options.idpIssuer - IdP issuer URL (default: server URL)
 * @param {object} options.ssl - SSL configuration { key, cert } (default null)
 * @param {string} options.root - Data directory path (default from env or ./data)
 * @param {boolean} options.subdomains - Enable subdomain-based pods for XSS protection (default false)
 * @param {string} options.baseDomain - Base domain for subdomain pods (e.g., "example.com")
 * @param {string} options.publicHost - This server's public host or URL. NIP-98 events
 *   signed for another server are refused; unset means no such check (#666)
 * @param {string} options.didNostrResolver - Base URL did:nostr documents are fetched
 *   from, as `<base>/<pubkey>.json` (default nostr.social) (#665)
 * @param {boolean} options.git - Enable Git HTTP backend for clone/push (default false)
 * @param {boolean} options.nostr - Enable Nostr relay (default false)
 * @param {string} options.nostrPath - Nostr relay WebSocket path (default '/relay')
 * @param {number} options.nostrMaxEvents - Max events in relay memory (default 1000)
 * @param {boolean} options.activitypub - Enable ActivityPub federation (default false)
 * @param {string} options.apUsername - ActivityPub username (default 'me')
 * @param {string} options.apDisplayName - ActivityPub display name
 * @param {string} options.apSummary - ActivityPub bio/summary
 * @param {string} options.apNostrPubkey - Nostr pubkey for identity linking
 * @param {boolean} options.webidTls - Enable WebID-TLS client certificate auth (default false)
 * @param {boolean} options.pay - Enable HTTP 402 paid /pay/* routes (default false)
 * @param {Array} options.plugins - App plugins to load (#206): [{ module, prefix, config, id }].
 * @param {boolean} options.pluginStrict - Fail listen() when a plugin's activate() throws; default false skips it with a 503 under its prefix (#645).
 *   Each module's activate(api) runs at startup; prefix is WAC-exempted via appPaths.
 *   See src/plugins.js for the api surface.
 * @param {number} options.payCost - Cost per request in satoshis (default 1)
 * @param {string} options.payMempoolUrl - Mempool API base URL (default testnet4)
 * @param {string} options.payAddress - Pod's MRC20 address for receiving token transfers
 */
export function createServer(options = {}) {
  // Content negotiation is OFF by default - we're a JSON-LD native server
  const connegEnabled = options.conneg ?? false;
  // WebSocket notifications are OFF by default
  const notificationsEnabled = options.notifications ?? false;
  // Identity Provider is OFF by default
  const idpEnabled = options.idp ?? false;
  const idpIssuer = options.idpIssuer;
  // Subdomain mode is OFF by default - use path-based pods
  const subdomainsEnabled = options.subdomains ?? false;
  const baseDomain = options.baseDomain || null;
  // Mashlib data browser is OFF by default
  // mashlibCdn: load from CDN; mashlibModule: URL to ES module entry point
  const mashlibModule = options.mashlibModule ?? false;
  const mashlibCdn = options.mashlibCdn ?? false;
  const mashlibEnabled = mashlibCdn || !!mashlibModule;
  const mashlibVersion = options.mashlibVersion ?? '2.0.0';
  // Panes loaded by the data browser page at start-up (#652). OFF by default.
  const panes = normalizePanes(options.panes);
  // Git HTTP backend is OFF by default - enables clone/push via git protocol
  const gitEnabled = options.git ?? false;
  // CORS proxy (#378) — OFF by default. Numeric settings get the
  // sane-default fallback if the env var or config file supplies a
  // non-finite/non-positive value (e.g. JSS_CORS_PROXY_MAX_BYTES=banana
  // would otherwise leave the cap as the string "banana", making
  // `bytesSeen > "banana"` always false and silently disabling the
  // safety limit).
  const positiveInt = (v, fallback) =>
    (typeof v === 'number' && Number.isFinite(v) && v > 0) ? v : fallback;
  const corsProxyEnabled = options.corsProxy === true;
  const corsProxyMaxBytes = positiveInt(options.corsProxyMaxBytes, 50 * 1024 * 1024);
  const corsProxyTimeoutMs = positiveInt(options.corsProxyTimeoutMs, 30_000);
  const corsProxyMaxRedirects = positiveInt(options.corsProxyMaxRedirects, 5);
  // Nostr relay is OFF by default
  const nostrEnabled = options.nostr ?? false;
  const nostrPath = options.nostrPath ?? '/relay';
  const nostrMaxEvents = options.nostrMaxEvents ?? 1000;
  // WebRTC signaling is OFF by default
  const webrtcEnabled = options.webrtc ?? false;
  const webrtcPath = options.webrtcPath ?? '/.webrtc';
  // Terminal (WebSocket shell) is OFF by default
  const terminalEnabled = options.terminal ?? false;
  // Tunnel proxy is OFF by default
  const tunnelEnabled = options.tunnel ?? false;
  const tunnelPath = options.tunnelPath ?? '/.tunnel';
  // Application mount points (plugin seam, #206): URL prefixes owned by
  // registered apps (e.g. a game mounted at /tideholm). Requests below an
  // app path skip the WAC hook — the app owns authentication and
  // authorization under its prefix, like /storage/ and /db/ already do.
  const appPaths = Array.isArray(options.appPaths)
    ? options.appPaths
        .filter((p) => typeof p === 'string')
        .map((p) => p.trim().replace(/\/+$/, '')) // '/myapp/' matches like '/myapp'
        .filter((p) => p.startsWith('/') && p.length > 1)
    : [];
  // App plugins (#206): loaded at startup, each entry's prefix joins
  // appPaths. The WAC hook reads the array per request, so pushes made
  // during plugin activation are honored.
  const pluginEntries = Array.isArray(options.plugins) ? options.plugins : [];
  // Plugins skipped after activate() threw (#645): [{ id, prefix, module, error }].
  // Exposed as fastify.pluginFailures so an operator (or a status plugin)
  // can see what is missing without grepping the boot log.
  const pluginFailures = [];
  // Parameterized reservations from api.reservePath (#602): compiled
  // matchers for path shapes like /:user/did.json that literal appPaths
  // prefixes cannot express. Same per-request read as appPaths.
  const appPathPatterns = [];
  // ActivityPub federation is OFF by default
  const activitypubEnabled = options.activitypub ?? false;
  const apUsername = options.apUsername ?? 'me';
  const apDisplayName = options.apDisplayName ?? options.apUsername ?? 'Anonymous';
  const apSummary = options.apSummary ?? '';
  const apNostrPubkey = options.apNostrPubkey ?? null;
  // Invite-only registration is OFF by default - open registration
  const inviteOnly = options.inviteOnly ?? false;
  // Single-user mode - creates pod on startup, disables registration
  const singleUser = options.singleUser ?? false;
  // Default null = root pod (#348). Pass an explicit singleUserName
  // to mount the pod at /<name>/ instead. Normalize the
  // historical `'/'` / `''` forms to null up front so downstream
  // code (remoteStoragePlugin, decorators, etc.) doesn't have to
  // re-check for the same three shapes.
  //
  // Pre-#348 installs (default 'me') that upgrade in place will see
  // a fresh empty root pod alongside their /me/ data. The fix is to
  // pass `--single-user-name me` on restart (or move data/me/* out
  // to the data root). At v0.0.x we accept that one-time
  // intervention rather than carrying detection magic in the code.
  const rawSingleUserName = options.singleUserName ?? null;
  const singleUserName =
    (rawSingleUserName === '/' || rawSingleUserName === '')
      ? null
      : rawSingleUserName;
  const singleUserPassword = options.singleUserPassword ?? null;
  // remoteStorage serves single-user pods only (#667). The routes and the
  // WebFinger link must agree on this name; apUsername can differ.
  const remoteStorageUser = singleUser ? (singleUserName || 'me') : null;
  // Default storage quota per pod (50MB default, 0 = unlimited)
  const defaultQuota = options.defaultQuota ?? 50 * 1024 * 1024;
  // WebID-TLS client certificate authentication is OFF by default
  const webidTlsEnabled = options.webidTls ?? false;
  // Live reload - injects script to auto-refresh browser on file changes
  const liveReloadEnabled = options.liveReload ?? false;
  // MongoDB-backed /db/ route is OFF by default
  const mongoEnabled = options.mongo ?? false;
  // MCP (Model Context Protocol) server — exposes the pod as a tool
  // surface for agents (Claude Desktop, Cursor, etc.). OFF by default.
  // See docs/mcp.md and #490.
  const mcpEnabled = options.mcp ?? false;
  // Provision a Schnorr secp256k1 owner key in /private/privkey.jsonld
  // when a single-user pod is first created. Phase 1 of #437. Off by
  // default: keys-on-disk is a real security tradeoff, opt-in keeps
  // the choice visible to the operator.
  //
  // Refuse the --provision-keys + --public combination at server-create
  // time so the operator hits the contradiction immediately rather than
  // by reading a leaked key from logs / the public web. See #442 review.
  //
  // Strict `=== true` (not `?? false`) coerces a misconfigured truthy
  // non-boolean (e.g. JSON config / env coercion handing in `'true'`
  // as a string) to false at the boundary. Without this, the root-pod
  // branch's `if (provisionKeysEnabled)` would activate while the
  // named-pod path's strict check downstream would not, leaving the
  // two pod shapes behaving differently for the same input.
  const provisionKeysEnabled = options.provisionKeys === true;
  assertProvisionKeysCompatible({
    provisionKeys: provisionKeysEnabled,
    isPublic: !!options.public
  });
  const mongoUrl = options.mongoUrl ?? 'mongodb://localhost:27017';
  const mongoDatabase = options.mongoDatabase ?? 'solid';
  // HTTP 402 paid /pay/ routes are OFF by default
  const payEnabled = options.pay ?? false;
  const payCost = options.payCost ?? 1;
  const payMempoolUrl = options.payMempoolUrl ?? 'https://mempool.space/testnet4';
  const payAddress = options.payAddress ?? null; // Pod's MRC20 address for token deposits
  const payToken = options.payToken ?? null; // Token ticker for primary market
  const payRate = options.payRate ?? 1; // Sats per token
  const payChains = options.payChains ?? null; // Multi-chain IDs (e.g. "tbtc3,tbtc4")

  // Requests allowed per client address; 0 turns the limit off (#672)
  const writeRateLimitMax = parseRateLimit(options.writeRateLimit, 'writeRateLimit');
  const podRateLimit = parseRateLimit(options.podRateLimit, 'podRateLimit');

  // Set data root via environment variable if provided
  if (options.root) {
    process.env.DATA_ROOT = options.root;
  }

  // Fastify options
  const loggerEnabled = options.logger ?? true;
  // Resolve bodyLimit from options. Numbers (programmatic, or env values
  // already coerced by parseEnvValue) pass through unchanged; strings
  // ("100MB" from CLI / config files) go through parseSize for
  // size-shorthand support. The typeof check matters because parseSize
  // calls `.match` on its input and would throw on a raw number. Falls
  // back to defaults.bodyLimit (20 MiB, #563) when unset. See #474.
  const bodyLimit = options.bodyLimit == null
    ? defaults.bodyLimit
    : (typeof options.bodyLimit === 'number' ? options.bodyLimit : parseSize(options.bodyLimit));
  const fastifyOptions = {
    logger: loggerEnabled ? { level: options.logLevel || 'info' } : false,
    disableRequestLogging: true,
    // Whose X-Forwarded-* headers to believe. The rate limits count per client
    // address, so this must not cover arbitrary clients (#356).
    trustProxy: parseTrustProxy(options.trustProxy),
    // Force close connections on server.close() (useful for tests with WebSockets)
    forceCloseConnections: options.forceCloseConnections ?? false,
    // Cap raw body size (see resolution above; configurable via
    // --body-limit / JSS_BODY_LIMIT / createServer({ bodyLimit })).
    bodyLimit,
    // Gracefully handle client TCP errors (ECONNRESET, EPIPE, etc.)
    clientErrorHandler: (err, socket) => {
      if (err.code === 'ECONNRESET' || err.code === 'EPIPE' || err.code === 'ECONNABORTED') {
        socket.destroy();
        return;
      }
      // Default Fastify behavior for other client errors
      socket.destroy(err);
    },
    // Catch Fastify-internal errors that fire BEFORE any user hook
    // runs — notably FST_ERR_BAD_URL on malformed percent-encoding
    // (`%g1`, truncated `%E0%`, invalid UTF-8). Without this, Fastify
    // writes the 400 response directly via `res.writeHead` and the
    // browser sees a CORS error (no Access-Control-Allow-*) instead
    // of the real status. #376.
    frameworkErrors: (err, request, reply) => {
      // ALWAYS apply CORS headers — matches the rest of the server's
      // behavior (every successful response sets CORS via the global
      // onRequest hook). getCorsHeaders defaults Allow-Origin to `*`
      // when the request didn't send an Origin header.
      const cors = getCorsHeaders(request.headers?.origin);
      for (const [k, v] of Object.entries(cors)) reply.header(k, v);
      const statusCode = err.statusCode ?? 400;
      reply.code(statusCode).type('application/json').send({
        // Use the HTTP status text (e.g. "Bad Request" for 400)
        // rather than err.name (which for FastifyError is the
        // unhelpful string "FastifyError"). Matches Fastify's
        // default error-body shape that pre-fix clients were
        // parsing.
        error: STATUS_CODES[statusCode] || 'Error',
        code: err.code,
        message: err.message,
        statusCode,
      });
    }
  };

  // Add HTTPS support if SSL config provided
  if (options.ssl && options.ssl.key && options.ssl.cert) {
    fastifyOptions.https = {
      key: options.ssl.key,
      cert: options.ssl.cert,
    };

    // Enable client certificate request for WebID-TLS
    if (webidTlsEnabled) {
      fastifyOptions.https.requestCert = true;
      // Don't reject unauthorized - we verify via WebID profile, not CA chain
      fastifyOptions.https.rejectUnauthorized = false;
    }
  }

  const fastify = Fastify(fastifyOptions);
  registerErrorHandler(fastify);

  // Add raw body parser for all content types
  fastify.addContentTypeParser('*', { parseAs: 'buffer' }, (req, body, done) => {
    done(null, body);
  });

  // Git content types need explicit handling (binary data)
  fastify.addContentTypeParser('application/x-git-receive-pack-request', { parseAs: 'buffer' }, (req, body, done) => {
    done(null, body);
  });
  fastify.addContentTypeParser('application/x-git-upload-pack-request', { parseAs: 'buffer' }, (req, body, done) => {
    done(null, body);
  });

  // Override the default application/json parser so the NIP-98 payload-hash
  // check (src/auth/nostr.js) can verify against the EXACT bytes the client
  // signed, not a re-serialization of the parsed object (#565). The default
  // parser discards the raw bytes once it produces an object, so capturing
  // req.rawBody here is the only point they still exist. Behaviour otherwise
  // mirrors Fastify 4's defaultJsonParser exactly — empty body → 400,
  // secure-json-parse (same prototype-pollution protection JSS gets today),
  // 400 on malformed — so no other request path changes. (Must
  // removeContentTypeParser first: Fastify throws on a duplicate type.)
  fastify.removeContentTypeParser('application/json');
  fastify.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    req.rawBody = body;
    if (body === '' || body == null) {
      // Match Fastify's FST_ERR_CTP_EMPTY_JSON_BODY exactly (code +
      // message + status), so the error-response shape — which surfaces
      // err.code — is identical to the default parser's.
      const err = new Error("Body cannot be empty when content-type is set to 'application/json'");
      err.code = 'FST_ERR_CTP_EMPTY_JSON_BODY';
      err.statusCode = 400;
      return done(err, undefined);
    }
    let json;
    try {
      // The malformed-JSON path already mirrors Fastify's default: it
      // sets statusCode 400 on the raw parser error without adding an FST
      // code (the default does the same), so no code is set here.
      json = sjson.parse(body);
    } catch (err) {
      err.statusCode = 400;
      return done(err, undefined);
    }
    done(null, json);
  });

  // Attach server config to requests
  // Raw request body for the application/json parser to stash (#565).
  fastify.decorate('pluginFailures', pluginFailures); // (#645)
  fastify.decorateRequest('rawBody', null);
  fastify.decorateRequest('connegEnabled', null);
  fastify.decorateRequest('notificationsEnabled', null);
  fastify.decorateRequest('idpEnabled', null);
  fastify.decorateRequest('inviteOnly', null);
  // read by the NIP-98 verifier: the lenient git rules apply only while git is on (#643)
  fastify.decorate('gitEnabled', gitEnabled);
  // read by the NIP-98 verifier: the name this server was configured with (#666)
  const publicHost = hostnameOf(options.publicHost);
  if (options.publicHost && !publicHost) {
    console.warn(`Warning: cannot read '${options.publicHost}' as this server's address, so Nostr logins signed for other servers are not refused.`);
  }
  fastify.decorate('publicHost', publicHost);
  // read by the NIP-98 verifier: where to look up a key's WebID (#665)
  fastify.decorate('didNostrResolver', options.didNostrResolver?.replace(/\/+$/, '') || undefined);
  fastify.decorateRequest('subdomainsEnabled', null);
  fastify.decorateRequest('baseDomain', null);
  fastify.decorateRequest('podName', null);
  fastify.decorateRequest('mashlibEnabled', null);
  fastify.decorateRequest('mashlibCdn', null);
  fastify.decorateRequest('mashlibVersion', null);
  fastify.decorateRequest('mashlibModule', null);
  fastify.decorateRequest('panes', null);
  fastify.decorateRequest('defaultQuota', null);
  fastify.decorateRequest('provisionKeys', null);
  fastify.decorateRequest('config', null);
  fastify.decorateRequest('liveReloadEnabled', null);
  fastify.decorateRequest('singleUser', null);
  fastify.decorateRequest('singleUserName', null);
  fastify.addHook('onRequest', async (request) => {
    request.connegEnabled = connegEnabled;
    request.notificationsEnabled = notificationsEnabled || liveReloadEnabled;
    request.idpEnabled = idpEnabled;
    request.inviteOnly = inviteOnly;
    request.subdomainsEnabled = subdomainsEnabled;
    request.baseDomain = baseDomain;
    request.mashlibEnabled = mashlibEnabled;
    request.mashlibCdn = mashlibCdn;
    request.mashlibVersion = mashlibVersion;
    request.mashlibModule = mashlibModule;
    request.panes = panes;
    request.defaultQuota = defaultQuota;
    request.provisionKeys = provisionKeysEnabled;
    request.config = { public: options.public, readOnly: options.readOnly };
    request.liveReloadEnabled = liveReloadEnabled;
    request.singleUser = singleUser;
    request.singleUserName = singleUserName;

    // Extract pod name from subdomain if enabled
    if (subdomainsEnabled && baseDomain) {
      const host = request.hostname;
      // Check if host is a subdomain of baseDomain
      if (host !== baseDomain && host.endsWith('.' + baseDomain)) {
        // Extract subdomain (e.g., "alice.example.com" -> "alice")
        const subdomain = host.slice(0, -(baseDomain.length + 1));
        // Only single-level subdomains (no dots)
        if (!subdomain.includes('.')) {
          request.podName = subdomain;
        }
      }
    }
  });

  // Unified access log — one line per request
  fastify.addHook('onResponse', async (request, reply) => {
    if (!request.log.isLevelEnabled('info')) return;
    request.log.info({
      method: request.method,
      url: request.url,
      statusCode: reply.statusCode,
      remoteAddress: request.ip || request.headers['x-forwarded-for'] || request.socket?.remoteAddress,
      responseTime: Math.round(reply.elapsedTime * 100) / 100,
      userAgent: request.headers['user-agent'] || undefined,
      referrer: request.headers.referer || undefined,
      contentLength: reply.getHeader('content-length') || undefined,
    }, `${request.method} ${request.url} ${reply.statusCode} ${Math.round(reply.elapsedTime)}ms`);
  });

  // Register rate limiting plugin
  // Protects against brute force attacks and resource exhaustion.
  // It only sees routes added after it has loaded, so it is registered before
  // every plugin that declares a limit, and the rate-limited routes in this
  // file are registered in their own scope rather than directly (#672).
  // `rateLimit: false` turns every limit off, for embedders that do their own.
  if (options.rateLimit !== false) {
    fastify.register(rateLimit, {
      global: false, // Don't apply globally, only to specific routes
      max: 100, // Default max requests per window
      timeWindow: '1 minute',
      errorResponseBuilder: (request, context) => Object.assign(
        new Error(`Rate limit exceeded. Try again in ${Math.ceil(context.ttl / 1000)} seconds.`),
        { statusCode: context.statusCode }
      )
    });
  }

  // @fastify/websocket must be registered exactly once, here at the root.
  // Every registration adds an 'upgrade' listener to the one shared HTTP
  // server, and the websocketServer decorator it sets is scoped to the
  // registering context, so a child plugin's `if (!fastify.websocketServer)`
  // guard cannot see a sibling plugin's registration. Registering at the root
  // makes the decorator visible to all children, so each guard below skips
  // and the server keeps a single listener. With one listener per feature,
  // every upgrade logged N-1 spurious "websocket upgrade failed" warnings
  // (ERR_HTTP_SOCKET_ASSIGNED) — see #545.
  const websocketNeeded = notificationsEnabled || liveReloadEnabled || nostrEnabled
    || webrtcEnabled || terminalEnabled || tunnelEnabled || pluginEntries.length > 0;
  if (websocketNeeded) {
    fastify.register(websocket);
  }

  // Register WebSocket notifications plugin if enabled (or live reload needs it)
  if (notificationsEnabled || liveReloadEnabled) {
    fastify.register(notificationsPlugin);
  }

  // Register Identity Provider plugin if enabled
  if (idpEnabled) {
    // singleUserName + jssVersion are threaded through for the
    // pod-data export endpoint (#353), which uses singleUserName to
    // resolve the pod's on-disk path and writes the version into
    // the export manifest for forensic / "what server made this"
    // purposes. Reading the package.json lazily here keeps the
    // export endpoint independent of any seedServerRoot work.
    let jssVersion = 'unknown';
    try {
      // Sync read because createServer isn't async and we need the
      // version to thread into idpPlugin registration below. The file
      // is tiny + on local disk. There is a second async read of
      // package.json in the onReady hook for seedServerRoot — both
      // are read-once at startup so drift is bounded to "package.json
      // changed between two ~ms-apart reads", which doesn't happen
      // in practice. Hoisting both into a memoized module-level
      // helper is a worthwhile follow-up but out of scope for #353.
      const pkgRaw = readFileSync(join(__dirname, '..', 'package.json'), 'utf8');
      jssVersion = JSON.parse(pkgRaw).version;
    } catch { /* keep 'unknown' */ }
    fastify.register(idpPlugin, {
      issuer: idpIssuer, inviteOnly, singleUser, singleUserName, jssVersion,
      registerRateLimit: podRateLimit,
    });
  }

  // Load app plugins (#206). Deferred into a register scope so the dynamic
  // imports and async activation run during fastify's startup. A plugin
  // that cannot be loaded fails listen(); one whose activate() throws is
  // skipped with a 503 under its prefix unless pluginStrict (#645).
  if (pluginEntries.length) {
    fastify.register(async (instance) => {
      const { loadPlugins } = await import('./plugins.js');
      await loadPlugins(instance, pluginEntries, {
        appPaths,
        appPathPatterns,
        strict: !!options.pluginStrict,
        pluginFailures,
        root: options.root || process.env.DATA_ROOT || './data',
        log: fastify.log,
        // api.serverInfo inputs (#601). ?? keeps an explicit port 0 —
        // "resolved at listen" — instead of masking it with the default.
        origin: {
          ssl: !!options.ssl,
          host: options.host,
          port: options.port ?? defaults.port,
          baseUrl: idpIssuer?.replace(/\/$/, '') || null,
        },
      });
    });
  }

  // Register Nostr relay if enabled
  if (nostrEnabled) {
    fastify.register(async (instance) => {
      await registerNostrRelay(instance, {
        path: nostrPath,
        maxEvents: nostrMaxEvents
      });
    });
  }

  // Register WebRTC signaling if enabled
  if (webrtcEnabled) {
    fastify.register(webrtcPlugin, { path: webrtcPath });
  }

  // Register terminal (WebSocket shell) if enabled
  if (terminalEnabled) {
    fastify.register(terminalPlugin, { path: '/.terminal', public: options.public || false });
  }

  // Register tunnel proxy if enabled
  if (tunnelEnabled) {
    fastify.register(tunnelPlugin, { path: tunnelPath });
  }

  let ownerWebId = null; // set by the single-user onReady hook below

  // Register ActivityPub plugin if enabled
  if (activitypubEnabled) {
    fastify.register(activityPubPlugin, {
      username: apUsername,
      displayName: apDisplayName,
      summary: apSummary,
      nostrPubkey: apNostrPubkey,
      remoteStorageUser,
      getOwnerWebId: () => ownerWebId
    });
  }

  // Register remoteStorage plugin. Its routes skip WAC and map onto the whole
  // data root, so they need a single owner: single-user mode only (#667).
  // Per-user storage for multi-user servers is tracked in #163.
  if (remoteStorageUser) {
    fastify.register(remoteStoragePlugin, {
      username: remoteStorageUser,
      getOwnerWebId: () => ownerWebId
    });
  }

  // Register MongoDB /db/ route if enabled
  if (mongoEnabled) {
    fastify.register(dbPlugin, { mongoUrl, mongoDatabase, singleUser });
  }

  // Register MCP server if enabled (issue #490)
  if (mcpEnabled) {
    fastify.register(mcpPlugin);
  }

  // Global CORS preflight
  fastify.addHook('onRequest', async (request, reply) => {
    // Add CORS headers to all responses
    const corsHeaders = getCorsHeaders(request.headers.origin);
    Object.entries(corsHeaders).forEach(([k, v]) => reply.header(k, v));

    // Add Updates-Via header for WebSocket notification discovery
    if (notificationsEnabled) {
      const wsProtocol = request.protocol === 'https' ? 'wss' : 'ws';
      reply.header('Updates-Via', `${wsProtocol}://${request.hostname}/.notifications`);
    }
    // Note: OPTIONS requests are handled by handleOptions to include Accept-* headers
  });

  // ActivityPub actor endpoint - dedicated route for /profile/card.jsonld with AP Accept header
  // Registered before wildcard routes to take priority
  if (activitypubEnabled) {
    fastify.route({
      method: 'GET',
      url: '/profile/card.jsonld',
      handler: async (request, reply) => {
        const accept = request.headers.accept || '';
        const wantsAP = accept.includes('activity+json') ||
                        accept.includes('ld+json; profile="https://www.w3.org/ns/activitystreams"');

        const actorHandler = getActorHandler();
        if (wantsAP && actorHandler) {
          const actor = actorHandler(request);
          return reply
            .type('application/activity+json')
            .send(actor);
        }

        // Not AP request - serve the HTML profile from disk
        // This is handled by importing the resource handler
        const { handleGet } = await import('./handlers/resource.js');
        return handleGet(request, reply);
      }
    });
  }

  // Security: Block access to dotfiles except allowed Solid-specific ones
  // This prevents exposure of .git/, .env, .htpasswd, etc.
  // Git protocol requests bypass this check when git is enabled
  fastify.addHook('onRequest', async (request, reply) => {
    // Allow git protocol requests through when git is enabled
    if (gitEnabled && isGitRequest(request.url)) {
      return;
    }

    // Allow pay routes through when pay is enabled (.balance, .deposit)
    if (payEnabled && isPayRequest(request.url)) {
      return;
    }

    // Allow WebRTC and tunnel endpoints through when enabled
    const urlNoQuery = request.url.split('?')[0];
    if (tunnelEnabled && (urlNoQuery === tunnelPath || urlNoQuery.startsWith('/tunnel/'))) {
      return;
    }
    if (webrtcEnabled && urlNoQuery === webrtcPath) {
      return;
    }
    if (terminalEnabled && urlNoQuery === '/.terminal') {
      return;
    }

    // App plugins own their prefix (#206) — a plugin mounted at a dot path
    // (e.g. the webrtc plugin at /.webrtc, matching core's historical URL)
    // must stay reachable, exactly as the WAC hook already defers to
    // appPaths. Read per request: plugin activation pushes entries.
    if (appPaths.some(p => urlNoQuery === p || urlNoQuery.startsWith(p + '/'))) {
      return;
    }

    // Only inspect the path component — splitting the full URL on '/'
    // would catch dot-prefixed segments inside query-string values
    // (e.g. /proxy?url=https://example.com/.git/config), rejecting
    // legitimate proxy requests for upstream URLs that happen to
    // contain dotfile-like path segments. The dotfile guard is about
    // *this* pod's filesystem, not what the URL looks like.
    //
    // Segments are percent-decoded before the check, the same way the
    // storage lookup decodes them (#639): `%2Egit` is `.git` on disk.
    // A path that cannot be decoded is refused rather than passed on.
    let forbidden;
    try {
      forbidden = findForbiddenDotfile(urlNoQuery);
    } catch (err) {
      return reply.code(400).send({ error: 'Bad Request', message: err.message });
    }

    if (forbidden) {
      return reply.code(403).send({ error: 'Forbidden', message: 'Dotfile access is not allowed' });
    }
  });

  // Git HTTP backend handler - uses git http-backend CGI
  // Authorization: Read for clone/fetch, Write for push
  if (gitEnabled) {
    fastify.addHook('preHandler', async (request, reply) => {
      if (!isGitRequest(request.url)) {
        return;
      }

      // App plugins own their prefix (#206, #616): a plugin that serves git
      // smart-HTTP under its mount (the forge at /forge/<owner>/<name>.git)
      // does its own authorization and runs its own backend. Core's git lane
      // is for the pod's repos; a git-looking URL below an app path falls
      // through to the plugin, exactly as the WAC hook and the dotfile guard
      // already defer to appPaths. Read per request: activation pushes entries.
      const urlNoQuery = request.url.split('?')[0];
      if (appPaths.some(p => urlNoQuery === p || urlNoQuery.startsWith(p + '/'))) {
        return;
      }

      // Determine required mode: Write for push, Read for clone/fetch
      const needsWrite = isGitWriteOperation(request.url);
      const requiredMode = needsWrite ? AccessMode.WRITE : AccessMode.READ;

      // Run WAC authorization with the correct mode for git operations
      const { authorized, webId, wacAllow, authError, paymentRequired } = await authorize(request, reply, { requiredMode });
      request.webId = webId;
      request.wacAllow = wacAllow;

      if (paymentRequired) {
        // Git CORS headers on the early return — same reasoning as the
        // 401/403 below: a browser git client must see the 402, not a
        // generic CORS/network error. See #548 / #371.
        setGitCorsHeaders(reply);
        return reply.code(402).send({ type: 'PaymentRequired', ...paymentRequired });
      }

      if (!authorized) {
        const message = needsWrite ? 'Write access required for push' : 'Read access required for clone';
        // Without the git CORS headers, browser-based git clients (e.g.
        // jss.live/git/) hitting an auth-gated repo saw a generic CORS
        // error instead of this 401/403 — the same failure mode #371
        // fixed inside handleGit. See #548.
        setGitCorsHeaders(reply);
        reply.header('WAC-Allow', wacAllow);
        if (!webId) {
          // No authentication - request Basic auth for git clients
          reply.header('WWW-Authenticate', 'Basic realm="Solid"');
        }
        return reply.code(webId ? 403 : 401).send({ error: message });
      }

      // Handle the git request directly
      return handleGit(request, reply);
    });
  }

  // HTTP 402 Payment Required handler for /pay/* routes
  if (payEnabled) {
    fastify.addHook('preHandler', createPayHandler({ cost: payCost, mempoolUrl: payMempoolUrl, payAddress, payToken, payRate, payChains }));
  }

  // CORS proxy (#378) — WAC-gated. Standard authorize() path runs against
  // /proxy as a virtual resource; pod owner controls access by writing an
  // .acl on /proxy (or inheriting from /.acl). OPTIONS preflight returns
  // 204 directly without auth so browser CORS checks succeed before sign-in.
  if (corsProxyEnabled) {
    fastify.addHook('preHandler', async (request, reply) => {
      const urlPath = request.url.split('?')[0];
      if (!isCorsProxyRequest(urlPath)) {
        return;
      }

      // OPTIONS preflight short-circuits to the handler (which returns
      // 204 + proxy CORS headers) without going through authorize() at
      // all. authorize() does have its own OPTIONS short-circuit, but
      // routing through here keeps the preflight off the auth/payment
      // path entirely — preflights must never debit ledgers or evaluate
      // PaymentConditions.
      if (request.method === 'OPTIONS') {
        return handleCorsProxy(request, reply, {
          maxBytes: corsProxyMaxBytes,
          timeoutMs: corsProxyTimeoutMs,
          maxRedirects: corsProxyMaxRedirects,
        });
      }

      // Don't override requiredMode — let authorize() derive it from the
      // request method via getRequiredMode(). GET/HEAD need READ on the
      // /proxy resource, POST needs APPEND/WRITE — pod owners can grant
      // these separately via ACL modes (e.g. acl:Read for browse-only,
      // acl:Append/Write for proxying side-effecting POSTs upstream).
      //
      // skipParentForMissing prevents authorize()'s "non-existent resource +
      // write method → check parent container" fallback from kicking in.
      // /proxy is a virtual endpoint with no backing storage, so the
      // fallback would route POST authorization to / (the root) instead
      // of /proxy — too permissive. With this flag, authorize() checks
      // ACLs against /proxy directly regardless of storage existence.
      const { authorized, webId, wacAllow, authError, paymentRequired, paid, balance, currency } =
        await authorize(request, reply, { skipParentForMissing: true });
      request.webId = webId;
      request.wacAllow = wacAllow;

      // Surface paid-access bookkeeping the same way the standard WAC
      // hook does (lines 564-569 below). When a /proxy ACL uses a
      // PaymentCondition and the caller has sufficient balance,
      // checkAccess() returns paid (the cost), balance, and currency —
      // browser-side renders charge UI off these. Without this, ledger
      // debit happens silently.
      if (paid !== undefined) {
        reply.header('X-Cost', String(paid));
        reply.header('X-Balance', String(balance));
        if (currency) reply.header('X-Pay-Currency', currency);
      }

      // Set WAC-Allow on success too, matching the global WAC hook
      // (line 562 area). Browser clients read it via Expose-Headers
      // to render auth UX. Without this, only 401/403/402 responses
      // carry WAC-Allow, which is inconsistent.
      reply.header('WAC-Allow', wacAllow);

      // ACL with a PaymentCondition surfaces as 402 here — mirrors the
      // git handler at src/server.js:418 and the standard WAC hook so
      // payment-gated /proxy ACLs behave consistently.
      if (paymentRequired) {
        setProxyCorsHeaders(reply);
        reply.header('WAC-Allow', wacAllow);
        return reply.code(402).send({ type: 'PaymentRequired', ...paymentRequired });
      }

      if (request.method !== 'OPTIONS' && !authorized) {
        // Apply proxy CORS headers BEFORE handleUnauthorized so the 401/403
        // is readable by browser clients (without these the browser surfaces
        // the response as a generic CORS failure — same shape as #374).
        setProxyCorsHeaders(reply);
        reply.header('WAC-Allow', wacAllow);
        return handleUnauthorized(request, reply, webId !== null, wacAllow, authError);
      }

      return handleCorsProxy(request, reply, {
        maxBytes: corsProxyMaxBytes,
        timeoutMs: corsProxyTimeoutMs,
        maxRedirects: corsProxyMaxRedirects,
      });
    });
  }

  // Authorization hook - check WAC permissions
  // Skip for pod creation endpoint (needs special handling)
  fastify.addHook('preHandler', async (request, reply) => {
    // Skip auth for pod creation, OPTIONS, IdP routes, mashlib, well-known, notifications, nostr, git, and AP
    const mashlibPaths = ['/mashlib.min.js', '/mash.css', '/841.mashlib.min.js'];
    const apPaths = ['/inbox', '/profile/card.jsonld/inbox', '/profile/card.jsonld/outbox', '/profile/card.jsonld/followers', '/profile/card.jsonld/following',
      '/api/v1/apps', '/api/v1/instance', '/api/v1/accounts/verify_credentials',
      '/oauth/authorize', '/oauth/token'];
    // Check if request wants ActivityPub content for profile
    const accept = request.headers.accept || '';
    const wantsAP = accept.includes('activity+json') || accept.includes('ld+json; profile="https://www.w3.org/ns/activitystreams"');
    const isProfileAP = activitypubEnabled && wantsAP && (request.url === '/profile/card.jsonld' || request.url.startsWith('/profile/card.jsonld?'));
    // An app-owned subtree (appPaths from createServer or a plugin prefix,
    // #582; reservePath claims, #602) skips WAC because the app owns auth
    // there. The LDP wildcards ('/*') sit beneath every app route, so a
    // path the app did NOT register would otherwise fall through to pod
    // storage with WAC already skipped: an unauthenticated read or write
    // (#611). Mark the request; the wildcard handlers answer 404 for it,
    // and OPTIONS answers a bare 204 without a storage lookup. This check
    // runs before the generic OPTIONS skip below so preflights are marked.
    if (appPaths.some(p => request.url === p || request.url.startsWith(p + '/') || request.url.startsWith(p + '?')) ||
        appPathPatterns.some(m => m.methods.has(request.method) && m.re.test(request.url))) {
      request.appPathExempt = true;
      return;
    }
    // The remoteStorage routes do their own owner check. Anything else under
    // /storage/ must not reach pod storage with WAC skipped, so it is marked
    // like an app path (#667).
    if (remoteStorageUser && request.url.startsWith('/storage/')) {
      request.appPathExempt = true;
      return;
    }
    // The built-in exemptions below are for requests with their own route.
    // One that matched the LDP wildcard instead goes to pod storage, so it
    // gets the WAC check like any other resource (#670).
    const reachesStorage = request.routeOptions.url === '/*';
    const isRead = request.method === 'GET' || request.method === 'HEAD';
    const isMashlibPath = mashlibPaths.some(p => request.url === p || request.url.startsWith(p + '.'));
    const isWellKnown = request.url.startsWith('/.well-known/');
    // Files under /.well-known/ and mashlib's own files are public to read.
    if (reachesStorage && isRead && (isWellKnown || isMashlibPath)) return;
    const isIdpPath = request.url === '/idp' || request.url.startsWith('/idp/') || request.url.startsWith('/idp?');
    if (reachesStorage && idpEnabled && isIdpPath) {
      request.appPathExempt = true;
      return;
    }
    if (request.method === 'OPTIONS') return;
    if (!reachesStorage && (
        request.url === '/.pods' ||
        request.url === '/.notifications' ||
        isIdpPath ||
        isWellKnown ||
        (nostrEnabled && request.url.startsWith(nostrPath)) ||
        (gitEnabled && isGitRequest(request.url)) ||
        (corsProxyEnabled && isCorsProxyRequest(request.url.split('?')[0])) ||
        (activitypubEnabled && apPaths.some(p => request.url === p || request.url.startsWith(p + '?'))) ||
        isProfileAP ||
        (payEnabled && isPayRequest(request.url)) ||
        (mongoEnabled && (request.url === '/db' || request.url.startsWith('/db/'))) ||
        (mcpEnabled && (request.url === '/mcp' || request.url.startsWith('/mcp?'))) ||
        (webrtcEnabled && (request.url === webrtcPath || request.url.startsWith(webrtcPath + '?'))) ||
        (terminalEnabled && (request.url === '/.terminal' || request.url.startsWith('/.terminal?'))) ||
        (tunnelEnabled && (request.url === tunnelPath || request.url.startsWith(tunnelPath + '?') || request.url.startsWith('/tunnel/'))) ||
        isMashlibPath)) {
      return;
    }

    // A PATCH that only adds triples (no deletes, no where clause) needs
    // acl:Append, not acl:Write: Solid Protocol §Writing Resources. This is
    // what lets a chat room grant the public Append so anyone can post but
    // nobody can rewrite or remove what others wrote.
    const authOptions = {};
    if (request.method === 'PATCH') {
      try {
        const body = Buffer.isBuffer(request.body) ? request.body.toString() : String(request.body ?? '');
        const parsed = parsePatch(body, request.headers['content-type'] || '', buildResourceUrl(request, request.url.split('?')[0]));
        request.parsedPatch = parsed;
        if (isInsertOnly(parsed)) authOptions.requiredMode = AccessMode.APPEND;
      } catch {
        // Malformed patches are reported by the handler; authorize as Write.
      }
    }
    const { authorized, webId, wacAllow, authError, paymentRequired, paid, balance, currency } = await authorize(request, reply, authOptions);

    // Store webId and wacAllow on request for handlers to use
    request.webId = webId;
    request.wacAllow = wacAllow;

    // Set WAC-Allow header for all responses (handlers may override)
    reply.header('WAC-Allow', wacAllow);

    // Set payment headers for paid access
    if (paid !== undefined) {
      reply.header('X-Cost', String(paid));
      reply.header('X-Balance', String(balance));
      if (currency) reply.header('X-Pay-Currency', currency);
    }

    // Handle payment-gated resources
    if (paymentRequired) {
      return reply.code(402).send({
        type: 'PaymentRequired',
        ...paymentRequired
      });
    }

    if (!authorized) {
      return handleUnauthorized(request, reply, webId !== null, wacAllow, authError);
    }
  });

  // Pod creation endpoint with rate limiting
  // Limited per IP per hour to prevent resource exhaustion and namespace squatting
  // Disabled in single-user mode
  if (singleUser) {
    fastify.post('/.pods', async (request, reply) => {
      return reply.code(403).send({ error: 'Forbidden', message: 'Pod creation disabled in single-user mode' });
    });
  } else {
    fastify.register(async (instance) => {
      instance.post('/.pods', {
        config: {
          rateLimit: podRateLimit > 0 && {
            max: podRateLimit,
            timeWindow: '1 hour',
            keyGenerator: (request) => request.ip
          }
        }
      }, handleCreatePod);
    });
  }

  // Mashlib CDN mode: redirect chunk requests to CDN
  if (mashlibEnabled && mashlibCdn) {
    const cdnBase = `https://unpkg.com/mashlib@${mashlibVersion}/dist`;
    // Lazy chunks are requested from the pod. mashlib 2.x names them
    // 841.mashlib.min.js; 3.x names them 799.js, 410.js (#654).
    const chunkPattern = /^\/\d+(\.mashlib\.min)?\.js(\.map)?$/;

    fastify.addHook('onRequest', async (request, reply) => {
      if (chunkPattern.test(request.url)) {
        const filename = request.url.split('/').pop();
        return reply.redirect(302, `${cdnBase}/${filename}`);
      }
    });
  }

  // Rate limit configuration for write operations
  // Protects against resource exhaustion and abuse
  const writeRateLimit = {
    config: {
      // Runs before the WAC hook has set request.webId, so it counts per IP.
      rateLimit: writeRateLimitMax > 0 && {
        max: writeRateLimitMax,
        timeWindow: '1 minute',
        keyGenerator: (request) => request.ip
      }
    }
  };

  // /.well-known/did/nostr/<pubkey>(.json|.jsonld)? — did:nostr HTTP
  // resolution for accounts on this pod (#407). Registered before the
  // LDP wildcard so it actually matches; without this the
  // dynamic-segment + .json suffix gets swallowed by the wildcard
  // GET /* handler below and never reaches our route.
  // The 405 method blocks for /.well-known/did/nostr/* must be
  // registered REGARDLESS of idpEnabled. The global auth preHandler
  // unconditionally skips WAC for any /.well-known/* request (that's
  // the spec-mandated public namespace), so without these blocks the
  // wildcard write handlers (PUT/POST/PATCH/DELETE /*) would still
  // accept unauthenticated writes under this namespace on non-IdP
  // deployments — anyone could PUT a file at
  // /.well-known/did/nostr/whatever.json. The GET/HEAD generation
  // (which actually serves DID docs) stays IdP-only since it reads
  // the IdP accounts index.
  const methodNotAllowed = async (request, reply) => reply.code(405)
    .header('Allow', 'GET, HEAD, OPTIONS')
    .send({ error: 'Method Not Allowed' });
  // OPTIONS must report the SAME `Allow` set as the 405s. Without
  // an explicit handler the request falls through to the wildcard
  // `OPTIONS /*` which advertises GET, HEAD, PUT, DELETE, PATCH,
  // POST — wrong for this namespace and confusing to CORS
  // preflights. We also set the full CORS header set (origin,
  // allowed-methods restricted to read-only, allowed-headers,
  // credentials, max-age) so browser preflights to this endpoint
  // succeed; bare 204 with only `Allow` would fail CORS.
  const optionsForReadOnlyNamespace = async (request, reply) => {
    const cors = getCorsHeaders(request.headers.origin);
    cors['Access-Control-Allow-Methods'] = 'GET, HEAD, OPTIONS';
    return reply.code(204)
      .header('Allow', 'GET, HEAD, OPTIONS')
      .headers(cors)
      .send();
  };
  for (const pat of [
    '/.well-known/did/nostr',
    '/.well-known/did/nostr/',
    '/.well-known/did/nostr/:pubkeyAndExt',
    '/.well-known/did/nostr/*',
    // /.well-known/nostr.json — NIP-05 mapping (#446). Same WAC-bypass
    // concern as /.well-known/did/nostr/*: the global preHandler skips
    // auth for /.well-known/* (the spec-mandated public namespace),
    // so without 405 blocks the wildcard write handlers would let
    // anyone PUT/DELETE/PATCH this file and hijack the pod's NIP-05
    // identity. GET/HEAD reach the LDP layer normally and serve the
    // file written by --provision-keys.
    '/.well-known/nostr.json',
    // The pane loader (#652) is served from the package, never from
    // storage; writes to its path are refused for the same reason.
    PANE_LOADER_PATH,
  ]) {
    fastify.put(pat, methodNotAllowed);
    fastify.post(pat, methodNotAllowed);
    fastify.patch(pat, methodNotAllowed);
    fastify.delete(pat, methodNotAllowed);
    fastify.options(pat, optionsForReadOnlyNamespace);
  }
  if (idpEnabled) {
    // Async plugin registration so the dynamic import lives in here,
    // not at module top level. Non-IdP deployments never enter this
    // branch and never pull in the IdP accounts module.
    fastify.register(async (instance) => {
      const { buildWellKnownDidNostrHandler } = await import('./idp/well-known-did-nostr.js');
      const wellKnownDidNostr = buildWellKnownDidNostrHandler();
      instance.get('/.well-known/did/nostr/:pubkeyAndExt', wellKnownDidNostr);
      // HEAD shares the GET implementation so headers (Content-Type,
      // Cache-Control, Last-Modified, etc.) match. Without this the
      // request falls through to the wildcard HEAD /* below and the
      // LDP layer returns 404 because there's no on-disk file.
      instance.head('/.well-known/did/nostr/:pubkeyAndExt', wellKnownDidNostr);
    });
  }

  // The pane loader (#652): one static file from the package, served only
  // when a data browser page can ask for it. Registered as a literal route
  // so it wins over the LDP wildcard below; Fastify derives HEAD from GET.
  // The page asks for it with ?v=<package version>, so it can be cached.
  if (mashlibEnabled && panes.length) {
    const paneLoaderSource = readFileSync(join(__dirname, 'mashlib', 'pane-loader.js'), 'utf8');
    fastify.get(PANE_LOADER_PATH, async (request, reply) => reply
      .header('Content-Type', 'text/javascript; charset=utf-8')
      .header('Cache-Control', 'public, max-age=3600')
      .send(paneLoaderSource));
  }

  // LDP routes - using wildcard routing
  // Read operations - no rate limit (handled by bodyLimit)
  // The LDP wildcards never serve an app-owned subtree (#611): a request
  // the WAC hook exempted as app-owned (request.appPathExempt) reaches
  // these only because the app registered no route for it, so it is a 404
  // inside the app's namespace, not a storage read or write.
  const notAppRoute = async (request, reply) => {
    if (!request.appPathExempt) return;
    reply.code(404).send({ error: 'Not Found', message: 'no route in application namespace' });
    return reply;
  };
  fastify.get('/*', { preHandler: notAppRoute }, handleGet);
  fastify.head('/*', { preHandler: notAppRoute }, handleHead);
  // A preflight under an app path must keep answering 204 (the CORS
  // headers are already set by the onRequest hook) or browsers cannot
  // call an app route that registered no OPTIONS handler. But it must not
  // run handleOptions, whose storage.stat and Link headers would disclose
  // whether something exists in pod storage below the prefix.
  const appOptions = async (request, reply) => {
    if (!request.appPathExempt) return;
    reply.code(204).send();
    return reply;
  };
  fastify.options('/*', { preHandler: appOptions }, handleOptions);

  // Write operations - rate limited
  fastify.register(async (instance) => {
    instance.put('/*', { ...writeRateLimit, preHandler: notAppRoute }, handlePut);
    instance.delete('/*', { ...writeRateLimit, preHandler: notAppRoute }, handleDelete);
    instance.post('/*', { ...writeRateLimit, preHandler: notAppRoute }, handlePost);
    instance.patch('/*', { ...writeRateLimit, preHandler: notAppRoute }, handlePatch);
    instance.post('/', writeRateLimit, handlePost);
  });

  // Root route
  fastify.get('/', handleGet);
  fastify.head('/', handleHead);
  fastify.options('/', handleOptions);

  // Server-root landing page: seed /index.html and a public-read /.acl
  // on first start (skip-if-exists, so operator-provided files are
  // preserved). See #433 / #276. Skipped in read-only deployments so
  // startup never mutates DATA_ROOT, and in --public mode: WAC is
  // bypassed there so the seeded .acl files would never be consulted,
  // and public mode's serve-a-directory use case (servejss) must not
  // write into the served tree.
  if (!options.readOnly && !options.public) {
    fastify.addHook('onReady', async () => {
      // A missing or unreadable package.json (some production bundles
      // omit it) shouldn't block seeding; fall back to "unknown".
      let version = 'unknown';
      try {
        const pkg = await readFile(join(__dirname, '..', 'package.json'), 'utf8');
        ({ version } = JSON.parse(pkg));
      } catch (err) {
        fastify.log.warn({ err }, 'Failed to read package.json version; seeding server root with version=unknown');
      }

      try {
        await seedServerRoot({
          version,
          singleUser,
          idp: idpEnabled,
          singleUserName,
          enabled: {
            idp: idpEnabled,
            nostr: nostrEnabled,
            webrtc: webrtcEnabled,
            activitypub: activitypubEnabled,
            git: gitEnabled,
            pay: payEnabled,
            notifications: notificationsEnabled,
            mashlib: mashlibEnabled,
            mongo: mongoEnabled,
            tunnel: tunnelEnabled,
            terminal: terminalEnabled
          }
        });
      } catch (err) {
        fastify.log.warn({ err }, 'Failed to seed server root');
      }
    });
  }

  // Single-user mode: create pod on startup if it doesn't exist
  if (singleUser) {
    fastify.addHook('onReady', async () => {
      // Determine base URL for pod URIs
      const protocol = options.ssl ? 'https' : 'http';
      const host = options.host === '0.0.0.0' ? 'localhost' : (options.host || 'localhost');
      const port = options.port || defaults.port;
      const baseUrl = idpIssuer?.replace(/\/$/, '') || `${protocol}://${host}:${port}`;
      const issuer = idpIssuer || `${baseUrl}/`;

      // Root pod (no name) vs named pod. After the singleUserName
      // normalization at the top of createServer(), null is the only
      // root-pod shape we need to recognize here.
      const isRootPod = !singleUserName;
      const podPath = isRootPod ? '/' : `/${singleUserName}/`;
      const podUri = isRootPod ? `${baseUrl}/` : `${baseUrl}/${singleUserName}/`;
      const displayName = isRootPod ? 'me' : singleUserName;

      // Check if pod already exists. Accept either the new `card.jsonld`
      // or legacy extensionless `card` layout so we don't re-seed a pod
      // that was created by an older JSS version. Compute the effective
      // WebID against whichever profile file actually resolves — a
      // legacy pod must keep its `/profile/card#me` WebID, otherwise the
      // seeded IDP account would point at a non-existent document.
      const hasJsonLd = await storage.exists(`${podPath}profile/card.jsonld`);
      const hasLegacy = !hasJsonLd && await storage.exists(`${podPath}profile/card`);
      const profileFile = hasJsonLd ? 'profile/card.jsonld'
                          : hasLegacy ? 'profile/card'
                          : 'profile/card.jsonld'; // fresh pod default
      const webId = `${podUri}${profileFile}#me`;
      ownerWebId = webId;
      const profileExists = hasJsonLd || hasLegacy;

      if (!profileExists) {
        fastify.log.info(`Creating single-user pod at ${podUri}...`);

        let creation;
        if (isRootPod) {
          // Root-level pod - create structure directly at /
          creation = await createRootPodStructure(webId, podUri, issuer, displayName);
        } else {
          // Named pod at /{name}/
          creation = await createPodStructure(
            singleUserName, webId, podUri, issuer, defaultQuota,
            { provisionKeys: provisionKeysEnabled }
          );
        }
        fastify.log.info(`Single-user pod created at ${podUri}`);

        // Surface the public side of any provisioned owner key, plus
        // a prominent backup reminder. The secret is NOT logged — it
        // lives on disk only, under /private/privkey.jsonld with
        // owner-only WAC and file mode 0o600.
        if (creation?.ownerKey) {
          // `podUri` already includes the trailing slash + any pod
          // name segment, so the same expression covers root and
          // named single-user pods.
          const keyPath = `${podUri}private/privkey.jsonld`;
          fastify.log.info(`Provisioned Schnorr secp256k1 owner key`);
          fastify.log.info(`  Public key file: ${keyPath}`);
          fastify.log.info(`  publicKeyMultibase: ${creation.ownerKey.publicMultibase}`);
          fastify.log.warn(
            `BACK UP ${keyPath} — losing this file means losing this identity. ` +
            'Filesystem reads bypass WAC; use FDE / OS keyring / restrictive umask ' +
            'for any pod that matters. See docs/provision-keys.md.'
          );

          // NIP-05 mapping for the bare domain (#446). Lives at the
          // server root regardless of whether the pod is at / or
          // /<name>/ — `.well-known/` is per-origin, not per-pod.
          // This branch covers BOTH single-user shapes (root pod via
          // createRootPodStructure, named pod via createPodStructure)
          // because the file is logically server-level identity, not
          // pod-internal data. Multi-user aggregation is the next
          // slice of #445. WAC bypass on /.well-known/* is balanced
          // by the 405 method-not-allowed guards registered earlier
          // so an attacker can't PUT-overwrite this mapping.
          await storage.createContainer('/.well-known/');
          const nip05Ok = await storage.write(
            '/.well-known/nostr.json',
            JSON.stringify({ names: { _: creation.ownerKey.publicHex } }, null, 2)
          );
          if (!nip05Ok) {
            fastify.log.warn(
              'Failed to write /.well-known/nostr.json — pod is provisioned ' +
              'but NIP-05 verification will not resolve to this server.'
            );
          } else {
            fastify.log.info(`NIP-05 mapping at ${baseUrl}/.well-known/nostr.json`);
          }
        }
      }

      // Seed an IDP account so the operator can actually log in. Without
      // this, single-user + --idp produces a pod but no credential, and
      // registration is intentionally disabled in single-user mode — so
      // the pod is unloggable until a password is set externally (#323).
      //
      // Root pods (#348) need this too: the pod has no name, but the IDP
      // still needs *some* username for the login form. Default to 'me'
      // — matches the WebID fragment, fits the historical convention.
      if (idpEnabled) {
        // The IDP also persists `podName` and surfaces it as the
        // `name` claim under the OIDC `profile` scope (see
        // src/idp/accounts.js). For root pods we use 'me' here too —
        // a null podName would leak through as a null/missing
        // profile.name on every login, which OIDC clients expect to
        // be a non-empty human-readable string.
        await seedSingleUserIdpAccount({
          fastify,
          username: isRootPod ? 'me' : singleUserName,
          webId,
          podName: isRootPod ? 'me' : singleUserName,
          providedPassword: singleUserPassword
        });
      }
    });
  }

  /**
   * Seed an IDP account for the single-user pod owner if one doesn't
   * already exist. Password sources, in priority order:
   *   1. `--single-user-password` / `JSS_SINGLE_USER_PASSWORD`
   *   2. interactive prompt (TTY only)
   *   3. error — server stays up but logs that login won't work yet
   */
  async function seedSingleUserIdpAccount({ fastify, username, webId, podName, providedPassword }) {
    const { findByUsername, createAccount } = await import('./idp/accounts.js');
    const existing = await findByUsername(username);
    if (existing) return; // already seeded — idempotent

    // Treat anything that isn't a non-empty string as "not provided" so
    // a misconfigured env coercion or stray boolean can't reach bcrypt.
    let password = (typeof providedPassword === 'string' && providedPassword.length > 0)
      ? providedPassword
      : null;

    if (!password) {
      if (process.stdin.isTTY && process.stdout.isTTY) {
        try {
          password = await promptPasswordOnce(`[jss] Set initial IDP password for "${username}": `);
        } catch (err) {
          fastify.log.warn({ err }, `Password prompt failed for "${username}"`);
          return;
        }
      } else {
        fastify.log.warn(
          `--single-user --idp: no password provided. Set --single-user-password or ` +
          `JSS_SINGLE_USER_PASSWORD before starting (or run on a TTY to be prompted). ` +
          `Login is currently not possible for "${username}".`
        );
        return;
      }
    }

    if (typeof password !== 'string' || password.length === 0) {
      fastify.log.warn(`Empty password — skipping IDP account creation for "${username}".`);
      return;
    }

    try {
      await createAccount({ username, password, webId, podName });
      fastify.log.info(`IDP account seeded for single-user "${username}".`);
    } catch (err) {
      fastify.log.error({ err }, `Failed to seed IDP account for "${username}"`);
    }
  }

  /**
   * Read a password from stdin without echoing it. Uses the public
   * `emitKeypressEvents` + raw-mode keypress API rather than overriding
   * the underscored `_writeToOutput` on a `readline.Interface`, which is
   * a private/unstable hook.
   */
  async function promptPasswordOnce(prompt) {
    const { emitKeypressEvents } = await import('node:readline');
    const stdin = process.stdin;
    const stdout = process.stdout;
    if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
      throw new Error('Interactive password prompt requires a TTY');
    }
    return new Promise((resolve, reject) => {
      let password = '';
      const wasRaw = stdin.isRaw === true;
      const onKeypress = (str, key = {}) => {
        if (key.ctrl && key.name === 'c') {
          cleanup();
          reject(new Error('Password prompt cancelled'));
          return;
        }
        if (key.name === 'return' || key.name === 'enter') {
          cleanup();
          resolve(password);
          return;
        }
        if (key.name === 'backspace' || key.name === 'delete') {
          password = password.slice(0, -1);
          return;
        }
        // Only accept printable input — reject C0/C1 control codes, so
        // escape sequences from arrow keys, function keys, etc. don't
        // sneak invisible bytes into the password buffer. Uses an explicit
        // ASCII/C1 control range rather than the \p{C} Unicode property
        // escape, which requires a full-ICU build and throws at parse time
        // on no-ICU runtimes (e.g. nodejs-mobile). See #520.
        if (!key.ctrl && !key.meta &&
            typeof str === 'string' && str.length > 0 &&
            /^[^\u0000-\u001f\u007f-\u009f]+$/.test(str)) {
          password += str;
        }
      };
      const cleanup = () => {
        stdin.removeListener('keypress', onKeypress);
        if (!wasRaw) stdin.setRawMode(false);
        stdout.write('\n');
        stdin.pause();
      };
      emitKeypressEvents(stdin);
      stdout.write(prompt);
      if (!wasRaw) stdin.setRawMode(true);
      stdin.resume();
      stdin.on('keypress', onKeypress);
    });
  }

  /**
   * Create root-level pod structure (for single-user mode with pod at /).
   * When --provision-keys is set, returns `{ ownerKey }` so the caller
   * can surface the public side in the startup banner. The returned
   * `ownerKey` includes secretHex and secretKeyMultibase — needed by
   * tests, present in case a future caller needs to perform a one-shot
   * sign before the file is read back via WAC. **Callers must not log
   * the secret.** The secret's only durable home is the on-disk file
   * under /private/ (mode 0o600, owner-only WAC).
   */
  async function createRootPodStructure(webId, podUri, issuer, displayName) {
    const { generateProfile, generatePreferences, generateTypeIndex, serialize } = await import('./webid/profile.js');
    const { generateOwnerAcl, generatePrivateAcl, generateInboxAcl, generatePublicFolderAcl, serializeAcl, relativizeOwnerWebId } = await import('./wac/parser.js');
    const { provisionOwnerKey } = await import('./keys/provision.js');

    // Create directories at root
    await storage.createContainer('/inbox/');
    await storage.createContainer('/public/');
    await storage.createContainer('/private/');
    await storage.createContainer('/settings/');
    await storage.createContainer('/profile/');

    // Generate the owner key in memory up-front (when --provision-keys
    // is set) so its VM can be injected into the WebID profile that
    // gets written last. On-disk persistence of the secret happens
    // *after* the ACL tree is in place — see the ordering block
    // further below.
    const ownerKey = provisionKeysEnabled
      ? provisionOwnerKey({ webId })
      : null;

    // Profile is written last (see the ACL/privkey block below).

    // Preferences and type indexes
    const prefs = generatePreferences({ webId, podUri });
    await storage.write('/settings/prefs.jsonld', serialize(prefs));

    const publicTypeIndex = generateTypeIndex(`${podUri}settings/publicTypeIndex.jsonld`, { listed: true });
    await storage.write('/settings/publicTypeIndex.jsonld', serialize(publicTypeIndex));

    const privateTypeIndex = generateTypeIndex(`${podUri}settings/privateTypeIndex.jsonld`, { listed: false });
    await storage.write('/settings/privateTypeIndex.jsonld', serialize(privateTypeIndex));

    // ACL files. Both `accessTo` (#428) and `acl:agent` (#430) are written
    // relatively so the on-disk pod isn't host-locked to whichever interface
    // the server happened to bind on first start. The owner WebID is
    // derived from the absolute `webId` and each .acl's location by
    // `relativizeOwnerWebId`, so any current or future profile layout
    // (modern `profile/card.jsonld#me`, legacy `profile/card#me`, etc.)
    // produces the correct relative IRI without hardcoding.
    const owner = aclBase => relativizeOwnerWebId(webId, podUri, aclBase);

    const rootAcl = generateOwnerAcl('./', owner(''), true);
    await storage.write('/.acl', serializeAcl(rootAcl));

    const privateAcl = generatePrivateAcl('./', owner('private/'));
    await storage.write('/private/.acl', serializeAcl(privateAcl));

    const settingsAcl = generatePrivateAcl('./', owner('settings/'));
    await storage.write('/settings/.acl', serializeAcl(settingsAcl));

    // publicTypeIndex: public read, overrides the private default inherited from /settings/
    const publicTypeIndexAcl = generateOwnerAcl('./publicTypeIndex.jsonld', owner('settings/'), false);
    await storage.write('/settings/publicTypeIndex.jsonld.acl', serializeAcl(publicTypeIndexAcl));

    const inboxAcl = generateInboxAcl('./', owner('inbox/'));
    await storage.write('/inbox/.acl', serializeAcl(inboxAcl));

    const publicAcl = generatePublicFolderAcl('./', owner('public/'));
    await storage.write('/public/.acl', serializeAcl(publicAcl));

    const profileAcl = generatePublicFolderAcl('./', owner('profile/'));
    await storage.write('/profile/.acl', serializeAcl(profileAcl));

    // Owner-key persistence + profile write (when --provision-keys is
    // on). Order is load-bearing for two distinct concerns
    // (#444 review):
    //
    //   1. WAC vacuum: write privkey *after* the ACL tree is in place
    //      so the secret file is born under owner-only WAC. Without
    //      this, there's a window where the file exists but no
    //      /private/.acl protects it; deny-by-default since #f43ecdf
    //      would mitigate to 401, but defence-in-depth beats relying
    //      on a security default holding. The single-user root pod is
    //      especially exposed since the URL is the server origin.
    //
    //   2. Orphan-VM: write privkey *before* the profile so a crash
    //      between the two leaves an orphan secret file (easy to
    //      delete) rather than an orphan VM in a published WebID
    //      profile that forever advertises an authentication method
    //      whose secret was never persisted.
    //
    // Combined: ACLs (above) → privkey (here) → profile (next).
    if (ownerKey) {
      const ok = await storage.write(
        '/private/privkey.jsonld',
        JSON.stringify(ownerKey.document, null, 2),
        { mode: 0o600 }
      );
      if (!ok) {
        throw new Error(
          'Failed to write owner key file at /private/privkey.jsonld'
        );
      }
    }
    // NIP-05 mapping is written outside this function (in the
    // single-user onReady block) so it covers both root pods and
    // named single-user pods (which take the createPodStructure
    // path), not just the root case. See #446.

    // Generate profile (with the owner key's VM landed in
    // verificationMethod when --provision-keys is on). Written last —
    // see ordering rationale above.
    const profile = generateProfile({ webId, name: displayName, podUri, issuer, ownerVm: ownerKey?.vm });
    await storage.write('/profile/card.jsonld', serialize(profile));

    // Note: Quota not initialized for root-level pods (no user directory).
    // Spread `ownerKey` only when set so the field is genuinely absent
    // (not `null`) on the no-provisioning path.
    return { ...(ownerKey && { ownerKey }) };
  }

  // Start file watcher for live reload (watches filesystem for external changes)
  if (liveReloadEnabled) {
    const dataRoot = options.root || process.env.DATA_ROOT || './data';
    const protocol = options.ssl ? 'https' : 'http';
    // Use configured port, or default; actual URL will be localhost
    const port = options.port || defaults.port;
    const baseUrl = `${protocol}://localhost:${port}`;
    startFileWatcher(dataRoot, baseUrl);
  }

  return fastify;
}

/**
 * Start the server
 */
export async function startServer(port = defaults.port, host = '0.0.0.0') {
  const server = createServer();

  try {
    await server.listen({ port, host });
    return server;
  } catch (err) {
    server.log.error(err);
    process.exit(1);
  }
}
