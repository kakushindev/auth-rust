### Added

- The default authentication flow verifies ES256 assertions for a known
  user with one supported WebAuthn security key.

### Fixed

- The native executor gives Django more time to return its throttle decision
  when the backend is busy.
