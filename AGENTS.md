# AGENTS.md

Guidance for AI coding agents working in **aember-auth**.

## What this is

A C++23 service in an aember LXC container: the device's identity towards
aember-fleet (README.md: what it does, auth.json). Same layout and CLI as aember-stats and
aember-monitor: `aember-cli/run.py` runs aember-build-helper's shared
`project-cli/` and only sets what differs (
`TESTS = "sdk"`, `RESOURCES_VERSION = "0.1.16"`, the first release whose
SDKs have mbedTLS instead of wolfSSL; nlohmann/json since 0.1.15).

```
include/aember-auth/   base64.h, device-key.h (Ed25519, Monocypher), http.h
                       (HTTP/1.1 over TCP/TLS), fleet-client.h (enroll,
                       login, requests), server.h (the Unix socket)
src/                   the same + main.cpp; tls.h, implemented on mbedTLS
                       in tls-mbedtls.cpp
third_party/monocypher Ed25519 (vendored 4.0.2, BSD-2-Clause; README)
cmake/backends.cmake   monocypher + the TLS library (SDK and fuzz builds)
tests/                 *-unittest via CTest; check.h (the SDK has no test
                       framework); test_fleet.cpp runs a fake fleet server
fuzz/                  libFuzzer targets (host clang build, ASan + UBSan),
                       seed corpus + dictionaries in fuzz/corpus/, run.sh
aember-container.json  the container (binds, restart policy)
tools/aember-build-helper  submodule: packs the container
```

## Socket protocol

`/run/aember-auth/auth.sock`, one JSON line per connection:

```
{"op": "status"}
  -> {"ok": true, "enrolled": true, "claimed": true|false|null,
      "claim_code": "XXXX-XXXX", "device_id": "...", "server": "..."}
{"op": "request", "method": "GET", "path": "/api/v1/device/desired"}
  -> {"ok": true, "status": 200, "content_type": "application/json"}
     then the response body until the connection closes
```

Errors are `{"ok": false, "error": "..."}`. Only `/api/v1/device/...`
paths are forwarded.

auth.json's optional `connect`: an address to connect to while the
certificate is still checked against the name in `server` (QEMU reaches its
host at 10.0.2.2). The container binds `/etc/aember/auth` (read-only),
`/var/lib/aember-auth` (device.key 0600, device.json) and
`/run/aember-auth` (`aember-container.json`).

## Rules

- Releases: push a `v*` tag; `.github/workflows/release.yml` (aember-build-helper's
  reusable `release-container.yml`) builds every aember target, signs each
  `.aember` with the `AEMBER_SIGNING_KEY` secret (the release key aember's
  boards trust) and publishes `<name>-<arch>.aember`.
- The device key never leaves this process: no API returns it, the socket
  only forwards requests. Keep it that way.
- The socket forwards only `/api/v1/device/` paths (no `..`): a local
  client gets the device's rights, not enrollment.
- The claim code (`claim-code.h`: base32 of the first 40 bits of
  SHA-256("aember-claim-v1\n" + public key)) is computed on both sides:
  aember-fleet's `security.claim_code` has the same test vector.
- The challenge message `aember-auth-v1\n<device_id>\n<nonce>` and the API
  paths are an interface with aember-fleet's server
  (`server/aember_fleet/security.py`, `app.py`): change both together.
- Licensing: aember-auth ships under the Aember License, so it must not
  link GPL code: TLS is mbedTLS (Apache-2.0). The wolfSSL backend
  (GPL-2.0-only) was removed with aember-resources v0.1.16, whose SDK has
  mbedTLS instead (aember's `doc/licensing/`). Ed25519 is Monocypher's,
  never the TLS library's. A new dependency needs its licence checked first.
- TLS: `src/tls.h` is the only TLS interface; a backend checks the
  certificate against the pinned CA and the name (SNI too).
  `tests/test_tls.cpp` runs it against `openssl s_server` (good
  certificate, wrong name, wrong CA, missing CA file). mbedTLS: the code
  builds against 2.28 (Ubuntu 24.04, CI's host job) and 3.6 (Yocto), keep
  it so.
- Tests build with the x64 SDK and run through its loader
  (`aember-cli/run.py test`). Locally, against an unreleased SDK:
  `AEMBER_RESOURCES_DIR=/aember_ws/aember-resources/yocto/build`.
- A test that pins down a fixed bug starts with a comment
  `Regression: <the bug>` (`grep -rn "Regression:"` lists them). Every bug
  fix gets one.
- Mutation testing: `aember-cli/run.py mutate [-n N] [-f FILE]` (the shared
  mutator from aember-build-helper: one operator flipped at a time in
  `src/*.cpp` except main.cpp, the unit tests rebuilt and run; report in
  `build/mutation/`). Weekly in CI (`.github/workflows/mutation.yml`, the
  survivors in the run summary). Score 2026-11-25: 84.2% -> 85.2% (209
  mutants). Most survivors need a live TLS server (TLS error paths) or
  are equivalent; write a test for a real gap, don't chase 100%.
- Fuzzing: `fuzz/run.sh [SECONDS] [TARGET...]` (CI: 60 s per target, the
  `fuzz` job). It is a host build with clang 18 and Ubuntu's mbedTLS and
  nlohmann-json, not the SDK (it has no clang/libFuzzer). Targets cover
  every input from outside the process: the socket (`fuzz_socket`), the
  fleet server's answers through a fake server (`fuzz_fleet_responses`),
  HTTP parsing, URLs, base64, auth.json, device.key/device.json. A new
  parser gets a target; a crash gets a fix, a `Regression:` unit test, and
  its input in `fuzz/corpus/<target>/`. nlohmann/json: `value()` and
  `get<T>()` throw on another type, and `dump()` throws on invalid UTF-8;
  check types (`is_string()` ...) and dump text from outside with
  `error_handler_t::replace`.
- Property-based tests: `tests/property.h` (`ForAll(name, runs, [](Gen&
  g) {...})`, seeded cases, no framework; a failing case prints the seed,
  `AEMBER_PROPERTY_SEED=<seed> AEMBER_PROPERTY_RUNS=1` reruns it, a big
  `AEMBER_PROPERTY_RUNS` runs more) in `tests/test_properties.cpp`: base64,
  HTTP responses in every framing read from pieces of random sizes, URLs,
  signatures, the challenge message. A new parser or format gets a
  round-trip property next to its fuzz target.
- Commit as Arian Ajdari; branches + PRs; merge when tests pass.
