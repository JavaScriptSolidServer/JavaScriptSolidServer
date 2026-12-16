/**
 * Invite code management for invite-only registration
 * Stores codes in /data/.server/invites.json
 */

import { promises as fs } from 'fs';
import { join } from 'path';
import crypto from 'crypto';
import { getDataRoot } from '../utils/url.js';
import { withLock } from '../storage/filesystem.js';

const INVITES_DIR = '.server';
const INVITES_FILE = 'invites.json';

/**
 * Get path to invites file
 */
function getInvitesPath() {
  return join(getDataRoot(), INVITES_DIR, INVITES_FILE);
}

/**
 * Ensure .server directory exists
 */
async function ensureServerDir() {
  const dirPath = join(getDataRoot(), INVITES_DIR);
  try {
    await fs.mkdir(dirPath, { recursive: true });
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
  }
}

/**
 * Load all invites from storage
 * @returns {Promise<object>} Map of code -> invite data
 */
export async function loadInvites() {
  try {
    const data = await fs.readFile(getInvitesPath(), 'utf-8');
    return JSON.parse(data);
  } catch (err) {
    if (err.code === 'ENOENT') {
      return {};
    }
    throw err;
  }
}

/**
 * Save invites to storage
 * @param {object} invites - Map of code -> invite data
 */
async function saveInvites(invites) {
  await ensureServerDir();
  // Written aside and renamed, so a reader never sees half a file.
  // Codes are credentials: a new file is owner-only, and an existing one keeps
  // its mode and owner (the CLI may run as another user than the server).
  const target = getInvitesPath();
  const tmp = `${target}.${process.pid}.tmp`;
  const current = await fs.stat(target).catch(() => null);
  await fs.writeFile(tmp, JSON.stringify(invites, null, 2), { mode: 0o600 });
  if (current) await fs.chown(tmp, current.uid, current.gid).catch(() => {});
  await fs.chmod(tmp, current ? current.mode & 0o777 : 0o600);
  await fs.rename(tmp, target);
}

/**
 * Run a read-modify-write of the invites file on its own. The CLI and the
 * server are separate processes, so this is the storage lock file.
 */
function withInvitesLock(fn) {
  return withLock(`/${INVITES_DIR}/${INVITES_FILE}`, fn);
}

function normalizeCode(code) {
  return code.toUpperCase().trim();
}

/**
 * Generate a random invite code
 * @returns {string} 8-character uppercase alphanumeric code
 */
function generateCode() {
  const bytes = crypto.randomBytes(6);
  // Base64 encode and take first 8 chars, uppercase, remove ambiguous chars
  return bytes.toString('base64')
    .replace(/[+/=]/g, '')
    .substring(0, 8)
    .toUpperCase()
    .replace(/O/g, '0')
    .replace(/I/g, '1')
    .replace(/L/g, '1');
}

/**
 * Create a new invite code
 * @param {object} options
 * @param {number} options.maxUses - Maximum number of uses (default 1)
 * @param {string} options.note - Optional note/description
 * @returns {Promise<{code: string, invite: object}>}
 */
export async function createInvite({ maxUses = 1, note = '' } = {}) {
  return withInvitesLock(async () => {
    const invites = await loadInvites();

    // Generate unique code
    let code;
    do {
      code = generateCode();
    } while (invites[code]);

    const invite = {
      created: new Date().toISOString(),
      maxUses,
      uses: 0,
      note
    };

    invites[code] = invite;
    await saveInvites(invites);

    return { code, invite };
  });
}

/**
 * List all invite codes
 * @returns {Promise<Array<{code: string, ...invite}>>}
 */
export async function listInvites() {
  const invites = await loadInvites();
  return Object.entries(invites).map(([code, invite]) => ({
    code,
    ...invite
  }));
}

/**
 * Revoke (delete) an invite code
 * @param {string} code - The invite code to revoke
 * @returns {Promise<boolean>} True if code existed and was deleted
 */
export async function revokeInvite(code) {
  return withInvitesLock(async () => {
    const invites = await loadInvites();
    const upperCode = normalizeCode(code);

    if (!invites[upperCode]) {
      return false;
    }

    delete invites[upperCode];
    await saveInvites(invites);
    return true;
  });
}

/**
 * Why a code cannot be used, or null if it can
 */
function inviteError(invites, code) {
  if (!code || typeof code !== 'string') return 'Invite code required';
  const invite = invites[normalizeCode(code)];
  if (!invite) return 'Invalid invite code';
  if (invite.uses >= invite.maxUses) return 'Invite code has been fully used';
  return null;
}

/**
 * Check an invite code without using it up
 * @param {string} code - The invite code to check
 * @returns {Promise<{valid: boolean, error?: string}>}
 */
export async function checkInvite(code) {
  const error = inviteError(await loadInvites(), code);
  return error ? { valid: false, error } : { valid: true };
}

/**
 * Use up one use of an invite code. Call it once everything else about the
 * sign-up has been checked, and releaseInvite() if the sign-up then fails.
 * @param {string} code - The invite code to use
 * @returns {Promise<{valid: boolean, error?: string}>}
 */
export async function consumeInvite(code) {
  return withInvitesLock(async () => {
    const invites = await loadInvites();
    const error = inviteError(invites, code);
    if (error) return { valid: false, error };
    invites[normalizeCode(code)].uses += 1;
    await saveInvites(invites);
    return { valid: true };
  });
}

/**
 * Give back a use taken by consumeInvite()
 * @param {string} code - The invite code
 */
export async function releaseInvite(code) {
  await withInvitesLock(async () => {
    const invites = await loadInvites();
    const invite = invites[normalizeCode(code)];
    if (!invite || invite.uses < 1) return; // revoked meanwhile
    invite.uses -= 1;
    await saveInvites(invites);
  });
}
