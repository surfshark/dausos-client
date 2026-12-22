# Changelog

All notable changes to this repository are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `Client.UpdateTunnel` replaces the tunnel under the running session.

### Changed

- A full `Reconnect` with `TunCreateCallback` moves the running device to the new session and tunnel instead of replacing it; an interceptor and `Stats` carry over.

### Fixed

- `Connect` after a failed `Reconnect` or `UpdateTunnel` ends the previous session and stops its rekey worker.

## [1.1.0] - 2026-12-16

### Versioning

First public release. Versions 0.x.y were pre-release builds and 1.0.x the
internal stable releases; 1.1.0 is everything collected together for the
open-source release. Tags before 1.1.0 are not published.

### Added

- First public release.
