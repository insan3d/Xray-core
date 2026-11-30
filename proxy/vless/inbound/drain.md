# Credential drain

`HandlerService.AlterInbound` accepts a distinct
`xray.app.proxyman.command.RemoveUserAndDrainOperation` for VLESS forward
credentials. The CLI exposes the operation as:

```text
xray api drainuser -server=ADDRESS -timeout=SECONDS -tag=INBOUND -email=USER -fingerprint=FULL_SHA256 -wire-fingerprint=WIRE_SHA256
```

The selector contains an email and two lowercase SHA256 digests. The full digest
hashes the lowercase canonical UUID string. For the wire digest, zero UUID bytes
6 and 7 (the VLESS routing bytes) before hashing its lowercase canonical string.
Keep both digests when adding a credential.

A successful RPC, reported by the CLI as `drained: true`, fences admission for
the selected credential, interrupts its active flows and waits for their handlers
and tracked copying workers to finish. This includes direct TCP/UDP, mux and
detached XUDP work. Other credentials and a replacement with the same email and
a different wire identity remain active. Plain user removal keeps its existing
behavior: established flows can continue.

Drain retires the selected identity and wire-equivalent aliases for the lifetime
of that inbound handler, including when the credential was already absent.
Retries after a timeout or lost acknowledgment are safe. A caller must maintain
desired state across handler reconstruction and process restarts. Reverse
credentials are unsupported. An unknown selector whose wire identity belongs to
another admitted or active credential fails without changing admission. If both
digests are unknown, the caller is responsible for supplying a matching pair.

Ownership follows work dispatched directly from the authenticated VLESS inbound;
it does not propagate through another VLESS connection or a local forwarding
chain. Drain waits for server-side completion; bytes already accepted by a peer
or the operating system may still arrive afterward.
