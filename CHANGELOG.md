# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `Client.UpdateTunnel` replaces the tunnel under the running session.

### Changed

- A full `Reconnect` with `TunCreateCallback` moves the running device to the new session and tunnel instead of replacing it; an interceptor and `Stats` carry over.
- `control.HTTPSTransport` offers its `ALPN` list exactly as given and no longer puts `http/1.1` in front of it. With an empty list, the default, the TLS handshake carries no ALPN extension. Some networks that inspect TLS reset connections that offer ALPN to servers they cannot inspect; without ALPN they pass. To offer `http/1.1` as before, set `ALPN` to `[]string{"http/1.1"}`. A protocol other than `http/1.1` is accepted only by a server configured to offer it; dausos-server's `alpn` option does that.
- `control.HTTPSTransport.NewClient` returns an error for an ALPN protocol that is empty or longer than 255 bytes, instead of failing at the handshake.

### Fixed

- `Connect` after a failed `Reconnect` or `UpdateTunnel` ends the previous session and stops its rekey worker.

## [1.1.0] - 2026-12-16

### Versioning

First public release. Versions 0.x.y were pre-release builds and 1.0.x the
internal stable releases; 1.1.0 is everything collected together for the
open-source release. Tags before 1.1.0 are not published.

### Added

- First public release.
