### Added

- The authenticator validation stage for a user whose one device is a TOTP
  device: the challenge, a correct code and the login after it are served
  natively. Wrong codes, throttled devices and other device types stay with
  Django.
