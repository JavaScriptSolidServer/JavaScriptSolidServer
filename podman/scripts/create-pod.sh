#!/usr/bin/env bash
# Create a pod (account) with a generated password and save its login to
# ~/.config/jss-dev/<pod>-account.txt (mode 600), where grant-webid.sh and
# the README examples look for it. The password is never printed.
#
# Usage: scripts/create-pod.sh <pod> [email]
#   e.g. scripts/create-pod.sh billy            (email defaults to billy@localhost)
#
# Environment:
#   JSS_URL       server base URL (default http://localhost:4443). It becomes
#                 part of the WebID, so use the public URL on a public server
#   ACCOUNT_FILE  where to save the login (default ~/.config/jss-dev/<pod>-account.txt)
#   INVITE        invite code to send (default: if the local container runs with
#                 JSS_INVITE_ONLY=true, a single-use code is created for you)
#   JSS_CONTAINER JSS container name (default jss-server)
#
# JSS allows 5 new accounts per client address per hour (JSS_POD_RATE_LIMIT).
# If you get HTTP 429, wait, or `make restart` to clear it.
#
# Requires curl, jq and openssl, and podman to create invite codes.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || [ -z "$1" ]; then
  sed -n '8,9p' "$0" >&2
  exit 2
fi

POD=$1
EMAIL=${2:-$POD@localhost}
JSS_URL=${JSS_URL:-http://localhost:4443}
JSS_URL=${JSS_URL%/}
ACCOUNT_FILE=${ACCOUNT_FILE:-$HOME/.config/jss-dev/$POD-account.txt}

if [ -e "$ACCOUNT_FILE" ]; then
  echo "$ACCOUNT_FILE already exists; not overwriting it." >&2
  exit 1
fi

JSS_CONTAINER=${JSS_CONTAINER:-jss-server}
INVITE=${INVITE:-}

response=$(mktemp)
new_invite=
cleanup() {
  rm -f "$response"
  # Don't leave an unused code behind if the pod wasn't created.
  [ -z "$new_invite" ] || podman exec "$JSS_CONTAINER" jss invite revoke "$new_invite" >/dev/null || true
}
trap cleanup EXIT

if [ -z "$INVITE" ] &&
   [ "$(podman exec "$JSS_CONTAINER" printenv JSS_INVITE_ONLY 2>/dev/null || true)" = true ]; then
  new_invite=$(podman exec "$JSS_CONTAINER" jss invite create --note "create-pod.sh: $POD" \
    | sed -n 's/^Created invite code: //p')
  [ -n "$new_invite" ] || { echo "Could not create an invite code in $JSS_CONTAINER." >&2; exit 1; }
  INVITE=$new_invite
fi

PASSWORD=$(openssl rand -base64 18)
body=$(jq -n --arg n "$POD" --arg e "$EMAIL" --arg p "$PASSWORD" --arg i "$INVITE" \
  '{name: $n, email: $e, password: $p} + (if $i == "" then {} else {invite: $i} end)')

status=$(printf '%s' "$body" | curl -sS -o "$response" -w '%{http_code}' \
  -X POST "$JSS_URL/.pods" -H 'Content-Type: application/json' --data-binary @-)

if [ "$status" != 201 ]; then
  echo "Creating pod '$POD' failed (HTTP $status):" >&2
  jq -c 'del(.token)' "$response" >&2 2>/dev/null || cat "$response" >&2
  if [ "$status" = 403 ] && [ -z "$INVITE" ]; then
    echo "If the server is invite-only, pass a code with INVITE=..., or set JSS_CONTAINER to its local container." >&2
  fi
  exit 1
fi
new_invite=  # used up

mkdir -p "$(dirname "$ACCOUNT_FILE")"
chmod 700 "$(dirname "$ACCOUNT_FILE")"
( umask 077
  { printf 'email=%s\npassword=%s\n' "$EMAIL" "$PASSWORD"
    jq -r '"webid=\(.webId)\npod=\(.podUri)"' "$response"; } > "$ACCOUNT_FILE.tmp" )
chmod 600 "$ACCOUNT_FILE.tmp" && mv "$ACCOUNT_FILE.tmp" "$ACCOUNT_FILE"

# The response also holds a long-lived token; don't print it.
jq -r '"WebID:   \(.webId)\nPod:     \(.podUri)"' "$response"
echo "Login:   $ACCOUNT_FILE"
