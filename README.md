# dausos-client

<img src="https://raw.githubusercontent.com/surfshark/dausos/main/.github/logo.svg" alt="Dausos logo" width="160">

Go library that runs the client side of a Dausos session: the HTTPS control plane over TLS 1.3 with an ML-DSA-87 server chain, the hybrid key exchange, rekeying, and the tunnel from dausos-core. Embed it in an app or service; dausos-cli is the reference embedding.

## Install

```sh
go get github.com/surfshark/dausos-client
```

Requires Go 1.27.4 or newer.

## Usage

| Step | Call |
| --- | --- |
| Trust the server's ML-DSA-87 root, or several in one PEM file (required; the system store is never used) | `control.PQSRoot.SetFile("root.pem")` |
| Create and connect | `c := vpn.NewClient(); td, err := c.Connect(&vpn.Options{...})` |
| Bring up the tunnel | Use `td.InternalAddress`, `td.ServerAddress`, `td.TunMTU`; on Windows the driver is configured for you |
| Network change | `c.Reconnect(&vpn.DynamicOptions{...}, false)` |
| Tunnel settings change where the tunnel must be recreated (Android, iOS) | `c.UpdateTunnel()`; the session, its keys and its sockets are kept |
| Observe | `event.SetHook(func(code event.Code, data string) {...})`; `c.State()`, `c.Stats()` |
| End | `c.Disconnect()` |

`Options` holds the server hostname and IP address, credentials, the shared label, the AEAD, stream and worker counts, the keepalive interval (`KeepaliveSeconds`; 0 sends keepalives at start and on reconnect only), the tunnel handle or creation callback, and the socket-protection callback that keeps the control and tunnel sockets outside the tunnel. Rekeying runs on the interval the server returns; `event.SessionExpiredNeedReconnect` means the session is gone and a full reconnect is needed.

A descriptor given as `TunFd` or returned by `TunCreateCallback` is duplicated and stays the caller's to close. When the callback runs again, on a full reconnect or on `UpdateTunnel`, close the one it returned before once the call has returned.

| Package | Purpose |
| --- | --- |
| `vpn` (root) | `Client`, `Options`, state machine, rekey worker |
| `control` | HTTPS transport: TLS 1.3, `SecP384r1MLKEM1024` only, ML-DSA-87 chain check, the trusted root registry; ALPN only as configured (`HTTPSTransport.ALPN`, none by default) |
| `event` | Event codes and the process-wide hook |
| `mtuprobe` | Optional ICMP path-MTU probe for `link_mtu` |

Implements the client side of the [Dausos Protocol Specification v1.0](https://github.com/surfshark/dausos/blob/v1.1.0/SPECIFICATION.md).

## License

Dausos is licensed under the Apache License 2.0 (see LICENSE). That licence includes a patent licence for this code (section 3).
Implementing the protocol without this code is a different matter: see
[PATENTS.md](https://github.com/surfshark/dausos/blob/main/PATENTS.md) in the dausos repository.

## Trademarks

"Dausos" and the Dausos logo are trademarks of Surfshark Holding B.V. See [TRADEMARKS.md](https://github.com/surfshark/dausos/blob/main/TRADEMARKS.md).
If you build on this code, please say so: "based on Dausos by Surfshark".

## Security

Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Every commit is signed off under the DCO (`git commit -s`).

## Governance

Dausos is maintained by Netflow UAB (Surfshark), part of the Surfshark group.
See [GOVERNANCE.md](https://github.com/surfshark/dausos/blob/main/GOVERNANCE.md).
