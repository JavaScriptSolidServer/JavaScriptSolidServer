/**
 * Inbox endpoint handler
 * Receives and processes incoming ActivityPub activities
 */

import { auth, outbox } from 'microfed'
import {
  saveActivity,
  addFollower,
  removeFollower,
  acceptFollowing
} from '../store.js'
import { getKeyId } from '../keys.js'
import { deliver } from '../deliver.js'
import { fetchWithRedirectGuard } from '../../auth/did-nostr.js'

/**
 * Fetch remote actor. Not cached: an old copy would lock out a server that has
 * changed its key. The URL comes from the sender, so the fetch is guarded: no
 * private addresses, and limits on redirects, time and size.
 * @param {string} id - Actor URL
 * @param {object} log - Logger instance (optional)
 * @returns {Promise<object|null>} Actor object or null
 */
async function fetchActor(id, log) {
  // Strip fragment for fetching
  const fetchUrl = id.replace(/#.*$/, '')

  try {
    const { status, body } = await fetchWithRedirectGuard(fetchUrl, {
      accept: 'application/activity+json',
      headers: { 'User-Agent': 'JSS/1.0 (+https://github.com/JavaScriptSolidServer/JavaScriptSolidServer)' }
    })
    if (status < 200 || status >= 300) {
      if (log) log.warn(`Actor fetch failed: ${status} for ${fetchUrl}`)
      return null
    }

    return JSON.parse(body)
  } catch (err) {
    if (log) log.error(`Actor fetch error for ${fetchUrl}: ${err.message}`)
    return null
  }
}

/**
 * Verify HTTP signature on incoming request
 * @param {object} request - Fastify request
 * @param {string} body - Request body
 * @returns {Promise<{valid: boolean, actor?: object, reason?: string}>}
 */
async function verifySignature(request, body) {
  const signature = request.headers['signature']
  if (!signature) {
    return { valid: false, reason: 'No signature header' }
  }

  // Parse signature header
  const sigParts = auth.parseSignatureHeader(signature)
  if (!sigParts) {
    return { valid: false, reason: 'Invalid signature format' }
  }

  const keyId = sigParts.keyId
  if (!keyId) {
    return { valid: false, reason: 'No keyId in signature' }
  }

  // Extract actor URL from keyId (strip fragment like #main-key)
  const actorUrl = keyId.replace(/#.*$/, '')

  // Fetch the actor to get their public key. Some servers give the key its own
  // URL, which answers with the actor or just the key. A document can claim any
  // id or owner, so that one is looked up, and only an actor found at its own id
  // counts.
  const withoutFragment = (id) => String(id).replace(/#.*$/, '')
  let foundAt = actorUrl
  let remoteActor = await fetchActor(foundAt, request.log)
  const claimed = withoutFragment(remoteActor?.owner || remoteActor?.id || foundAt)
  if (claimed !== foundAt) {
    foundAt = claimed
    remoteActor = await fetchActor(foundAt, request.log)
  }
  if (!remoteActor?.id || withoutFragment(remoteActor.id) !== foundAt) {
    return { valid: false, reason: `Could not fetch actor: ${actorUrl}` }
  }

  const publicKeyPem = remoteActor.publicKey?.publicKeyPem
  if (!publicKeyPem) {
    return { valid: false, reason: 'Actor has no public key' }
  }

  // The signature must cover the body (through its digest), the path and the
  // host, or it could be reused with another message or on another server.
  const signed = (sigParts.headers || '').toLowerCase().split(' ')
  const missing = ['(request-target)', 'host', 'digest'].filter(h => !signed.includes(h))
  if (missing.length > 0) {
    return { valid: false, reason: `Signature does not cover ${missing.join(', ')}` }
  }
  if (!auth.verifyDigest(body, request.headers['digest'])) {
    return { valid: false, reason: 'Digest mismatch' }
  }

  // Build path from URL
  const url = new URL(request.url, `http://${request.hostname}`)

  // Verify signature
  try {
    const valid = auth.verify({
      publicKey: publicKeyPem,
      signature,
      method: request.method,
      path: url.pathname,
      headers: { ...request.headers, host: request.hostname }
    })
    return valid ? { valid, actor: remoteActor } : { valid, reason: 'Signature does not match' }
  } catch (err) {
    return { valid: false, reason: `Verification error: ${err.message}` }
  }
}

/**
 * Create inbox handler
 * @param {object} config - AP configuration
 * @param {object} keypair - RSA keypair
 * @returns {Function} Fastify handler
 */
export function createInboxHandler(config, keypair) {
  return async (request, reply) => {
    // Parse body
    let activity
    let body
    try {
      body = typeof request.body === 'string'
        ? request.body
        : request.body.toString()
      activity = JSON.parse(body)
    } catch {
      return reply.code(400).send({ error: 'Invalid JSON' })
    }

    // Only act on what the sender has signed, and only for themselves
    const sigResult = await verifySignature(request, body)
    if (!sigResult.valid) {
      request.log.warn(`Signature verification failed: ${sigResult.reason}`)
      return reply.code(401).send({ error: 'Invalid signature' })
    }
    if (activity.actor !== sigResult.actor.id) {
      request.log.warn(`Activity from ${activity.actor} was signed by ${sigResult.actor.id}`)
      return reply.code(403).send({ error: 'Signed by a different actor' })
    }

    // Validate activity
    if (!activity.type) {
      return reply.code(400).send({ error: 'Missing activity type' })
    }

    // Save activity
    if (activity.id) {
      saveActivity(activity)
    }

    // Handle activity by type
    const protocol = request.headers['x-forwarded-proto'] || request.protocol
    const host = request.headers['x-forwarded-host'] || request.hostname
    const baseUrl = `${protocol}://${host}`
    const profileUrl = `${baseUrl}/profile/card.jsonld`
    const actorId = `${profileUrl}#me`

    request.log.info(`Received ${activity.type} from ${activity.actor}`)

    switch (activity.type) {
      case 'Follow':
        await handleFollow(activity, sigResult.actor, actorId, profileUrl, keypair, request.log)
        break

      case 'Undo':
        await handleUndo(activity, request.log)
        break

      case 'Accept':
        handleAccept(activity, request.log)
        break

      case 'Create':
        request.log.info(`New post: ${activity.object?.content?.slice(0, 50)}...`)
        break

      case 'Like':
        request.log.info(`Liked: ${activity.object}`)
        break

      case 'Announce':
        request.log.info(`Boosted: ${activity.object}`)
        break

      default:
        request.log.info(`Unhandled activity type: ${activity.type}`)
    }

    // Accept the activity
    return reply.code(202).send()
  }
}

/**
 * Handle Follow activity
 */
async function handleFollow(activity, followerActor, actorId, profileUrl, keypair, log) {
  // Add to followers
  addFollower(activity.actor, followerActor.inbox)
  log.info(`New follower: ${followerActor.preferredUsername || activity.actor}`)

  // Send Accept
  const accept = outbox.createAccept(actorId, activity)

  try {
    await deliver({
      activity: accept,
      inbox: followerActor.inbox,
      privateKey: keypair.privateKey,
      keyId: `${profileUrl}#main-key`
    })
    log.info(`Sent Accept to ${followerActor.inbox}`)
  } catch (err) {
    log.error(`Failed to send Accept: ${err.message}`)
  }
}

/**
 * Handle Undo activity
 */
async function handleUndo(activity, log) {
  if (activity.object?.type === 'Follow') {
    removeFollower(activity.actor)
    log.info(`Unfollowed by ${activity.actor}`)
  }
}

/**
 * Handle Accept activity (our follow was accepted)
 */
function handleAccept(activity, log) {
  if (activity.object?.type === 'Follow') {
    const target = typeof activity.object.object === 'string'
      ? activity.object.object
      : activity.object.object?.id
    if (target) {
      acceptFollowing(target)
      log.info('Follow accepted!')
    }
  }
}

export default { createInboxHandler }
