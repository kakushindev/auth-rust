### Added

- A login that an application starts (`authorize` without a session) is
  served natively from its first executor step, with the application's name
  and launch URL in the identification challenge.
- Login steps continue sessions Django wrote, so a login whose requests
  alternate between stock and Gapura pods stays native wherever Gapura
  answers.
- `authorize` with a cold planner cache (the first one after each login).

### Fixed

- `Vary` after a native login lists `Cookie` first, as Django's CSRF
  middleware writes it.
