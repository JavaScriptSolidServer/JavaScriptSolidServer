/**
 * Deliver an activity to a remote inbox
 */

import { auth } from 'microfed'
import { validateExternalUrl } from '../utils/ssrf.js'
import { discardBody } from '../utils/bounded-body.js'

const TIMEOUT_MS = 5000

/**
 * Sign and send an activity. Inbox URLs come from remote actor documents, so
 * they are checked like any other untrusted URL: no private addresses, no
 * redirects, and a time limit.
 * @param {object} options
 * @param {object} options.activity - Activity to send
 * @param {string} options.inbox - Target inbox URL
 * @param {string} options.privateKey - Sender's private key (PEM)
 * @param {string} options.keyId - Sender's key ID
 * @throws {Error} If the URL is refused or the inbox does not accept the activity
 */
export async function deliver({ activity, inbox, privateKey, keyId }) {
  const { valid, error } = await validateExternalUrl(inbox, {
    requireHttps: process.env.NODE_ENV === 'production'
  })
  if (!valid) throw new Error(`Refused inbox ${inbox}: ${error}`)

  const body = JSON.stringify(activity)
  const res = await fetch(inbox, {
    method: 'POST',
    headers: {
      ...auth.sign({ privateKey, keyId, method: 'POST', url: inbox, body }),
      'Content-Type': 'application/activity+json',
      Accept: 'application/activity+json'
    },
    body,
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS)
  })
  discardBody(res)
  if (!res.ok) throw new Error(`Inbox ${inbox} answered ${res.status}`)
}
