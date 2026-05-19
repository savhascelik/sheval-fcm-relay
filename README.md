# Sheval — FCM Relay

Stateless Firebase Cloud Function used by [Sheval](https://github.com/savhascelik/sheval)
(Gemma 4 Good Hackathon submission) to deliver end-to-end encrypted
messages between the child device and the parent device.

The relay never sees plaintext. It accepts a ciphertext envelope, looks
up the peer FCM token, and forwards the data message via the Firebase
Admin SDK. All E2EE encryption and key exchange happen inside the
Sheval Android app.

## Setup

```bash
cd functions
npm install
npm run build
firebase deploy --only functions
```

After deploy, copy the printed function URL and store it in the Sheval
app under the `fcm.relay_endpoint` setting.

## Local emulator

```bash
npm run serve
# http://127.0.0.1:5001/<project-id>/<region>/relay
```

## API

`POST /relay`

```json
{
  "peer_token": "<FCM token>",
  "priority": "high",
  "msg_type": "ALERT_CRITICAL",
  "protocol_version": "1",
  "sender_role": "CHILD",
  "timestamp_ms": "1736150400000",
  "nonce": "<base64url, 12 bytes>",
  "ciphertext": "<base64url>",
  "aad": "<base64url>"
}
```

Responses: `200` on success, `400` for bad input, `410` if the peer
token is no longer registered, `429` on FCM quota, `500` on server
error.

## Security

- The relay only forwards ciphertext; it has no decryption keys.
- Logs contain category metadata only (`msg_type`, `priority`); tokens,
  ciphertext, and nonces are never logged.
- Production deployments should additionally gate the function behind
  Firebase App Check or a custom authenticator.
