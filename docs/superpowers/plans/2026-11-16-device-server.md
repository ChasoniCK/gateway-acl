# Device server pinning Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement in this session. Existing unrelated edits must remain intact.

**Goal:** Let a device use one chosen subscription server and fail closed.

**Architecture:** Persist an opaque connection fingerprint and safe display name in devices.json. Generate owned inline route rule sets and terminal source routes in the panel's sing-box config; nftables blocks direct forwarding and IPv6 for pinned MACs. Reuse backend switching for transactional changes.

**Tech Stack:** Python standard library, existing sing-box/Xray, nftables, inline JS.

**Spec:** docs/superpowers/specs/2026-11-16-device-server-design.md (approved by user).

## Global Constraints

- Standard library only; preserve existing dirty changes.
- No fallback to another server or direct connection.
- No secret addresses or credentials in browser data.
- Keep both README languages in sync.

## Review Focus

- Renamed/reordered nodes retain a connection fingerprint.
- Missing/disabled nodes reject before generic DNS/private/direct routes.
- Backend down, quick profiles, and IPv6 cannot bypass the assignment.
- DHCP address changes must update source routes and preserve identity.
- Failed config/start/save restores device selection and tunnel config.

### Task 1: Routing and guard

Files: panel.py selftest, build_singbox, ruleset; singbox_sub.py remains pure.

- [x] Add failing assertions for independent source routes, rejection, stable fingerprints, and nft guards.
- [x] Run panel selftest to observe missing behavior.
- [x] Add server_fingerprint(out), device_server_options(rows), and device route generation in build_singbox(..., devices=None).
- [x] Protect pinned MACs and IPv4 sources from direct forwarding; block IPv6 transit and unexpected IPv4 sources on a pinned MAC.
- [x] Run panel and converter selftests.

### Task 2: Transactional device edits and UI

Files: panel.py device API, track_macs, backend preparation, browser template and strings.

- [x] Add tests for validated selections, missing MAC, bypass conflict, backend rollback and DHCP moves.
- [x] Extend switch_backend and _prepare_backend with candidate devices; add commit_devices(old, new, runner=None, applier=None).
- [x] Route pin-related edits/deletes/moves through that transaction under _vpn_lock; retain lightweight rename/timer behavior.
- [x] Add browser-safe server options and an automatic/server picker to expanded device details.
- [x] Run selftest and check JS syntax with node.

### Task 3: Documentation and verification

Files: README.md, README.ru.md, docs/singbox.md, AGENTS.md and CLAUDE.md ownership notes.

- [x] Document pin behavior, missing MAC requirement, IPv6 blocking, and existing-connection restart behavior.
- [x] Run panel/converter selftests, installer syntax and available lint/check tools.
- [x] Review complete change, report local vs live verification accurately. Leave changes uncommitted because the workspace already contains unrelated edits.

## Execution record

- User approved the design and explicitly asked to implement it; continued in this session without additional approval gates.
- Added regression tests before implementing routes and transactions; observed expected failures for missing feature helpers, invalid interface naming, corrupt config shape, and startup crash consistency, then fixed them.
- Independent review identified empty/duplicate TUN names, startup protection timing, interrupted assignment commits and torn sing-box/Xray writes. All were fixed and reviewed again; no substantial findings remain.
- Ruling: known MAC required and pinned IPv6 blocked, because the device catalog only tracks IPv4 addresses.
- Ruling: connection parameter changes make a stored assignment unavailable; names and node ordering do not change connection identity.
- Ruling: a panel startup with pins restarts both backend halves under the firewall guard, because valid files and healthy units cannot prove a consistent live Xray port mapping.
- No deferred review findings. Existing unrelated edits were preserved; no commits or deployment performed.

## Verification

- Homebrew Python 3.14: full panel and converter selftests pass. The macOS system Python lacks hashlib.scrypt, so it cannot run the existing complete authentication tests.
- Node: generated page JavaScript syntax and automatic/selected/missing/escaped picker cases pass.
- sing-box 1.14.4: generated source-route/inline-rule-set/reject config passes `check` with Linux-only auto_redirect and interface name removed for the macOS binary. The full Linux configuration is not claimed tested locally.
- CI nftables fixture generator executes locally and covers both named TUN allowances and IPv6 drops. Added real Linux `nft -c` coverage to the workflow; that CI job has not been run here.
- Installer bash syntax and git diff whitespace checks pass. shellcheck and Linux nft are unavailable on this Mac.
- Live exit IP, UDP/DNS and IPv6 behavior on the user's gateway remain untested; deployment was outside this local implementation.
