/**
 * Configuration Loading
 *
 * Loads config from (in order of precedence):
 * 1. CLI arguments (highest)
 * 2. Environment variables (JSS_*)
 * 3. Config file (config.json)
 * 4. Defaults (lowest)
 */

import fs from 'fs-extra';
import path from 'path';

/**
 * Default configuration values
 */
export const defaults = {
  // Server
  port: 4443,
  host: '0.0.0.0',
  root: './data',
  // Maximum request body size in bytes (or a size string when supplied
  // via CLI / config file, e.g. "100MB"). 20 MiB default (#563) — a
  // generous out-of-the-box limit for common workloads (larger `git
  // push`, media uploads, bigger RDF documents). Raise via --body-limit
  // / JSS_BODY_LIMIT for established app repos (#474); lower it for
  // tighter memory-DoS protection.
  bodyLimit: 20 * 1024 * 1024,

  // SSL
  sslKey: null,
  sslCert: null,

  // Features
  multiuser: true,
  conneg: false,
  notifications: false,

  // Identity Provider
  idp: false,
  idpIssuer: null,

  // Subdomain mode (XSS protection)
  subdomains: false,
  baseDomain: null,

  // Mashlib data browser
  mashlib: false,
  mashlibCdn: false,
  mashlibVersion: '3.1.0',
  mashlibModule: false,
  // Pane module URLs the data browser loads at start-up (#652):
  // an array, or a comma-separated string. Empty: off.
  panes: null,

  // Git HTTP backend
  git: false,

  // CORS proxy (#378) — pod-hosted, WAC-gated proxy for browser apps to
  // fetch arbitrary upstreams that don't return CORS headers.
  corsProxy: false,
  corsProxyMaxBytes: 50 * 1024 * 1024, // 50 MB ceiling on upstream response size
  corsProxyTimeoutMs: 30_000,           // 30 s deadline for upstream to send headers (504 if exceeded). The timeout does not apply during body streaming — body size is capped by corsProxyMaxBytes; see follow-up for streaming-phase timeout.
  corsProxyMaxRedirects: 5,             // each redirect re-validated for SSRF

  // Nostr relay
  nostr: false,
  nostrPath: '/relay',
  nostrMaxEvents: 1000,

  // WebRTC signaling
  webrtc: false,
  webrtcPath: '/.webrtc',

  // Terminal (WebSocket shell access)
  terminal: false,

  // Tunnel (decentralized ngrok)
  tunnel: false,
  tunnelPath: '/.tunnel',

  // ActivityPub federation
  activitypub: false,
  apUsername: 'me',
  apDisplayName: null,
  apSummary: null,
  apNostrPubkey: null,

  // Where did:nostr documents are looked up; null means nostr.social (#665)
  didNostrResolver: null,

  // Invite-only registration
  inviteOnly: false,

  // Single-user mode (personal pod server)
  singleUser: false,
  // null = root pod (mounted at server origin, WebID at
  // /profile/card.jsonld#me). A string mounts the pod at /<name>/ —
  // useful when more than one Solid identity coexists on the same
  // origin, or when the operator wants the pre-#348 /me/ shape.
  singleUserName: null,
  // Initial IDP password seeded on first single-user pod creation. If
  // unset and --idp is enabled, the server prompts on a TTY or logs a
  // warning and continues startup on non-TTY (so the pod is created but
  // is not yet loggable until a password is set).
  singleUserPassword: null,

  // Provision a Schnorr secp256k1 owner key on pod creation, written
  // to <pod>/private/privkey.jsonld in W3C CID v1.0 Multikey format
  // (Phase 1 of #437). Off by default — keys-on-disk is a security
  // tradeoff and we want operators to opt in deliberately.
  provisionKeys: false,

  // WebID-TLS client certificate authentication
  webidTls: false,

  // Storage quota (bytes) - 50MB default
  defaultQuota: 50 * 1024 * 1024,

  // Rate limits per client address; 0 turns one off (#672)
  writeRateLimit: 600,  // PUT/POST/PATCH/DELETE per minute, counted per method
  podRateLimit: 5,      // new accounts per hour, POST /.pods and /idp/register each

  // Proxies whose X-Forwarded-* headers are believed (#356): 'loopback',
  // a comma-separated list of addresses/CIDRs, a hop count, true or false
  // The default is this machine and private networks (#675).
  trustProxy: 'loopback, linklocal, uniquelocal',

  // Public mode - skip WAC, allow unauthenticated access
  public: false,

  // Read-only mode - disable PUT/DELETE/PATCH
  readOnly: false,

  // Live reload - inject script to auto-refresh browser on file changes
  liveReload: false,

  // HTTP 402 paid access
  pay: false,
  payCost: 1,
  payMempoolUrl: 'https://mempool.space/testnet4',
  payAddress: null,
  payToken: null,
  payRate: 1,
  payChains: null,  // comma-separated chain IDs, e.g. "tbtc3,tbtc4"

  // MongoDB-backed /db/ route
  mongo: false,
  mongoUrl: 'mongodb://localhost:27017',
  mongoDatabase: 'solid',

  // MCP (Model Context Protocol) server — pod as a tool surface for agents (#490)
  mcp: false,

  // Plugins (#206): fail the boot when a plugin's activate() throws, instead
  // of skipping it with a 503 under its prefix (#645)
  pluginStrict: false,

  // Logging
  logger: true,
  quiet: false,
  logLevel: 'info',

  // Paths
  configPath: './.jss',
};

/**
 * Map of environment variable names to config keys
 */
const envMap = {
  JSS_PORT: 'port',
  JSS_HOST: 'host',
  JSS_ROOT: 'root',
  JSS_SSL_KEY: 'sslKey',
  JSS_SSL_CERT: 'sslCert',
  JSS_MULTIUSER: 'multiuser',
  JSS_CONNEG: 'conneg',
  JSS_NOTIFICATIONS: 'notifications',
  JSS_QUIET: 'quiet',
  JSS_LOG_LEVEL: 'logLevel',
  JSS_CONFIG_PATH: 'configPath',
  JSS_IDP: 'idp',
  JSS_IDP_ISSUER: 'idpIssuer',
  JSS_SUBDOMAINS: 'subdomains',
  JSS_BASE_DOMAIN: 'baseDomain',
  JSS_MASHLIB: 'mashlib',
  JSS_MASHLIB_CDN: 'mashlibCdn',
  JSS_MASHLIB_VERSION: 'mashlibVersion',
  JSS_MASHLIB_MODULE: 'mashlibModule',
  JSS_PANES: 'panes',
  JSS_GIT: 'git',
  JSS_CORS_PROXY: 'corsProxy',
  JSS_CORS_PROXY_MAX_BYTES: 'corsProxyMaxBytes',
  JSS_CORS_PROXY_TIMEOUT_MS: 'corsProxyTimeoutMs',
  JSS_CORS_PROXY_MAX_REDIRECTS: 'corsProxyMaxRedirects',
  JSS_BODY_LIMIT: 'bodyLimit',
  JSS_NOSTR: 'nostr',
  JSS_NOSTR_PATH: 'nostrPath',
  JSS_NOSTR_MAX_EVENTS: 'nostrMaxEvents',
  JSS_WEBRTC: 'webrtc',
  JSS_WEBRTC_PATH: 'webrtcPath',
  JSS_TERMINAL: 'terminal',
  JSS_TUNNEL: 'tunnel',
  JSS_TUNNEL_PATH: 'tunnelPath',
  JSS_ACTIVITYPUB: 'activitypub',
  JSS_AP_USERNAME: 'apUsername',
  JSS_AP_DISPLAY_NAME: 'apDisplayName',
  JSS_AP_SUMMARY: 'apSummary',
  JSS_AP_NOSTR_PUBKEY: 'apNostrPubkey',
  JSS_DID_NOSTR_RESOLVER: 'didNostrResolver',
  JSS_INVITE_ONLY: 'inviteOnly',
  JSS_SINGLE_USER: 'singleUser',
  JSS_SINGLE_USER_NAME: 'singleUserName',
  JSS_SINGLE_USER_PASSWORD: 'singleUserPassword',
  JSS_PROVISION_KEYS: 'provisionKeys',
  JSS_WEBID_TLS: 'webidTls',
  JSS_DEFAULT_QUOTA: 'defaultQuota',
  JSS_WRITE_RATE_LIMIT: 'writeRateLimit',
  JSS_POD_RATE_LIMIT: 'podRateLimit',
  JSS_TRUST_PROXY: 'trustProxy',
  JSS_PUBLIC: 'public',
  JSS_READ_ONLY: 'readOnly',
  JSS_LIVE_RELOAD: 'liveReload',
  JSS_PAY: 'pay',
  JSS_PAY_COST: 'payCost',
  JSS_PAY_MEMPOOL_URL: 'payMempoolUrl',
  JSS_PAY_ADDRESS: 'payAddress',
  JSS_PAY_TOKEN: 'payToken',
  JSS_PAY_RATE: 'payRate',
  JSS_PAY_CHAINS: 'payChains',
  JSS_MONGO: 'mongo',
  JSS_MONGO_URL: 'mongoUrl',
  JSS_MONGO_DATABASE: 'mongoDatabase',
  JSS_MCP: 'mcp',
  JSS_PLUGIN_STRICT: 'pluginStrict',
};

/**
 * Parse a size string like "50MB" or "1GB" to bytes
 */
export function parseSize(str) {
  const match = str.match(/^(\d+(?:\.\d+)?)\s*(B|KB|MB|GB|TB)?$/i);
  if (!match) return parseInt(str, 10) || 0;

  const num = parseFloat(match[1]);
  const unit = (match[2] || 'B').toUpperCase();
  const multipliers = { B: 1, KB: 1024, MB: 1024**2, GB: 1024**3, TB: 1024**4 };
  return Math.floor(num * (multipliers[unit] || 1));
}

/**
 * Resolve a rate limit option to a whole number, falling back to its default.
 * A typo must not quietly turn a limit off, so anything else throws.
 */
export function parseRateLimit(value, key) {
  if (value === undefined || value === null) return defaults[key];
  const num = typeof value === 'string' && value.trim() ? Number(value) : value;
  if (!Number.isInteger(num) || num < 0) {
    throw new Error(`Invalid ${key} '${value}': use a whole number, or 0 for no limit`);
  }
  return num;
}

/**
 * Resolve the trustProxy option to the form Fastify takes. Environment
 * variables and CLI flags arrive as strings.
 */
export function parseTrustProxy(value) {
  if (value === undefined || value === null || value === '') return defaults.trustProxy;
  if (typeof value !== 'string') return value;
  const str = value.trim();
  if (str.toLowerCase() === 'true') return true;
  if (str.toLowerCase() === 'false') return false;
  return /^\d+$/.test(str) ? Number(str) : str;
}

/**
 * Config keys whose values are genuinely boolean. Only these get the
 * "true"/"false" string coercion below — otherwise a user-supplied
 * password (or any other string-valued option) like "true"/"false"
 * would silently turn into a boolean and break downstream code (e.g.
 * bcrypt hashing).
 */
const BOOLEAN_KEYS = new Set([
  'ssl',
  'conneg',
  'subdomains',
  'mashlib',
  'mashlibCdn',
  'git',
  'corsProxy',
  'nostr',
  'webrtc',
  'terminal',
  'tunnel',
  'activitypub',
  'inviteOnly',
  'multiuser',
  'singleUser',
  'provisionKeys',
  'webidTls',
  'public',
  'readOnly',
  'liveReload',
  'pay',
  'mongo',
  'mcp',
  'pluginStrict',
  'idp',
  'notifications',
  'logger',
  'quiet'
]);

/**
 * Parse a value from environment variable string
 */
function parseEnvValue(value, key) {
  if (value === undefined) return undefined;

  // Boolean values — only for known boolean keys; everything else
  // stays a string so passwords / tokens / arbitrary text aren't
  // silently coerced to booleans.
  if (BOOLEAN_KEYS.has(key)) {
    if (value.toLowerCase() === 'true') return true;
    if (value.toLowerCase() === 'false') return false;
  }

  // Numeric values for known numeric keys
  if ((key === 'port' ||
       key === 'nostrMaxEvents' ||
       key === 'payCost' ||
       key === 'payRate' ||
       key === 'corsProxyMaxBytes' ||
       key === 'corsProxyTimeoutMs' ||
       key === 'corsProxyMaxRedirects') && !isNaN(value)) {
    return parseInt(value, 10);
  }

  // Size values (quota, body limit)
  if (key === 'defaultQuota' || key === 'bodyLimit') {
    return parseSize(value);
  }

  return value;
}

/**
 * Load configuration from environment variables
 */
function loadEnvConfig() {
  const config = {};

  for (const [envVar, configKey] of Object.entries(envMap)) {
    const value = process.env[envVar];
    if (value !== undefined) {
      config[configKey] = parseEnvValue(value, configKey);
    }
  }

  return config;
}

/**
 * Parse one --plugin flag value: module[@prefix] (#594).
 *
 * The prefix separator is the LAST '@' whose remainder starts with '/',
 * so scoped package specifiers parse unambiguously:
 *   '@scope/pkg/plugin.js@/app' -> { module: '@scope/pkg/plugin.js', prefix: '/app' }
 *   '@scope/pkg/plugin.js'      -> { module: '@scope/pkg/plugin.js' }
 *   './chat/plugin.js@/chat'    -> { module: './chat/plugin.js', prefix: '/chat' }
 *
 * Per-plugin config objects and explicit ids stay config-file territory;
 * entries here go through the loader's usual validation untouched.
 */
export function parsePluginFlag(value) {
  const str = String(value);
  const at = str.lastIndexOf('@/');
  if (at >= 0) {
    // at === 0 yields module: '' ('@/app' has no module) — the loader's
    // "each entry needs a module" beats a confusing import error.
    return { module: str.slice(0, at), prefix: str.slice(at + 1) };
  }
  return { module: str };
}

/**
 * Load configuration from a JSON file
 */
async function loadFileConfig(configFile) {
  if (!configFile) return {};

  try {
    const fullPath = path.resolve(configFile);
    if (await fs.pathExists(fullPath)) {
      const content = await fs.readFile(fullPath, 'utf8');
      return JSON.parse(content);
    }
  } catch (e) {
    console.error(`Warning: Failed to load config file: ${e.message}`);
  }

  return {};
}

/**
 * Merge configuration sources
 * @param {object} cliOptions - Options from command line
 * @param {string} configFile - Path to config file (optional)
 * @returns {Promise<object>} Merged configuration
 */
export async function loadConfig(cliOptions = {}, configFile = null) {
  // Load from file first
  const fileConfig = await loadFileConfig(configFile || cliOptions.config);

  // Load from environment
  const envConfig = loadEnvConfig();

  // Merge in order: defaults < file < env < cli
  const config = {
    ...defaults,
    ...fileConfig,
    ...envConfig,
    ...filterUndefined(cliOptions),
  };

  // Derive additional settings
  if (config.quiet) {
    config.logger = false;
  }

  // Validate log level
  const validLevels = ['fatal', 'error', 'warn', 'info', 'debug', 'trace'];
  if (!validLevels.includes(config.logLevel)) {
    console.warn(`Invalid log level '${config.logLevel}', falling back to 'info'. Valid levels: ${validLevels.join(', ')}`);
    config.logLevel = 'info';
  }

  // Mashlib requires content negotiation for Turtle support
  if (config.mashlib || config.mashlibCdn || config.mashlibModule) {
    config.conneg = true;
  }

  // Single-user mode strongly implies the built-in IdP. Operators seeding
  // a password for `me` on localhost almost always want the IdP enabled
  // so clients can authenticate. Imply --idp unless the user explicitly
  // disabled it from any config source — CLI, env, or config file (see #331).
  if (config.singleUser && !config.idp) {
    const idpExplicitlyDisabled =
      cliOptions.idp === false ||
      envConfig.idp === false ||
      fileConfig.idp === false;
    if (idpExplicitlyDisabled) {
      // Respect the explicit disable. Warn only when there is no external
      // --idp-issuer either: without the built-in IdP and without an
      // external issuer, /.well-known/openid-configuration returns 404
      // and clients fail with confusing OIDC discovery errors. If the
      // operator pointed JSS at an external issuer, no footgun applies.
      if (!config.idpIssuer) {
        console.warn('⚠️  --single-user is enabled but --idp is disabled and no --idp-issuer is set. Clients won\'t be able to authenticate. Use --idp, or pass an external --idp-issuer.');
      }
    } else {
      config.idp = true;
    }
  }

  // Validate SSL config
  if ((config.sslKey && !config.sslCert) || (!config.sslKey && config.sslCert)) {
    throw new Error('Both --ssl-key and --ssl-cert must be provided together');
  }

  config.ssl = !!(config.sslKey && config.sslCert);

  return config;
}

/**
 * Filter out undefined values from an object
 */
function filterUndefined(obj) {
  const result = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined) {
      result[key] = value;
    }
  }
  return result;
}

/**
 * Save configuration to a file
 */
export async function saveConfig(config, configFile) {
  const toSave = { ...config };
  // Remove derived/runtime values
  delete toSave.ssl;
  delete toSave.logger;
  // Never persist secrets to a static config file. The password is
  // expected to come from --single-user-password or
  // JSS_SINGLE_USER_PASSWORD at runtime, not be written into .jss/config.
  delete toSave.singleUserPassword;

  await fs.ensureDir(path.dirname(configFile));
  await fs.writeFile(configFile, JSON.stringify(toSave, null, 2));
}

/**
 * Print configuration (for debugging)
 */
export function printConfig(config) {
  console.log('\nConfiguration:');
  console.log('─'.repeat(40));
  console.log(`  Port:          ${config.port}`);
  console.log(`  Host:          ${config.host}`);
  console.log(`  Root:          ${path.resolve(config.root)}`);
  console.log(`  SSL:           ${config.ssl ? 'enabled' : 'disabled'}`);
  console.log(`  Multi-user:    ${config.multiuser}`);
  if (config.singleUser) {
    const isRootPod = config.singleUserName === '/' || !config.singleUserName;
    let details = isRootPod ? '/ (root pod)' : config.singleUserName;
    // The "login as me" hint and password line only make sense when
    // the built-in IdP is on. With --no-idp / external issuer there's
    // no built-in login form, so don't imply one exists.
    if (config.idp) {
      if (isRootPod) details += ', login as "me"';
      const pwSource = config.singleUserPassword
        ? 'provided'
        : (process.stdin.isTTY ? 'will prompt at startup' : 'missing — login disabled');
      details += ` (password: ${pwSource})`;
    }
    console.log(`  Single-user:   ${details}`);
  }
  console.log(`  Conneg:        ${config.conneg}`);
  console.log(`  Notifications: ${config.notifications}`);
  console.log(`  IdP:           ${config.idp ? (config.idpIssuer || 'enabled') : 'disabled'}`);
  console.log(`  Subdomains:    ${config.subdomains ? (config.baseDomain || 'enabled') : 'disabled'}`);
  console.log(`  Mashlib:       ${config.mashlibModule ? `module (${config.mashlibModule})` : config.mashlibCdn ? `CDN v${config.mashlibVersion}` : 'disabled'}`);
  if (config.pay) {
    console.log(`  Pay:           ${config.payCost} sat/req`);
    if (config.payToken) console.log(`  Token:         ${config.payToken} @ ${config.payRate} sat/token`);
  }
  if (config.mongo) console.log(`  MongoDB:       ${config.mongoUrl} (${config.mongoDatabase})`);
  console.log('─'.repeat(40));
}
