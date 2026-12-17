### Added

- The default login flow serves an ordinary wrong authenticator code retry
  natively, preserving the failed-attempt auditing and device throttle.
- Authenticated OAuth2 requests with explicit consent can start the consent
  flow natively when the authorization flow has a warm empty plan.
