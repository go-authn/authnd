# Changelog

Changes that a deployment has to know about, newest first. Earlier releases
are described in their pull requests and release notes.

## v0.26.3

- Requires `go-authn/oidc` v0.13.1: refusals that repeat text from a token
  (header names, `crit` entries, `kid`, issuer, audiences) are cut to 64 bytes,
  and `"b64":false` is refused even without `crit`. A header with `crit` or with
  data after the header object was already refused (v0.13.0).
- **OAUTHBEARER accepts several spaces after `Bearer`** (RFC 6750 2.1:
  `"Bearer" 1*SP b64token`); one space was required before.
- README: RFC 7515 4 asks for unique member names; refusing another case of a
  registered name is a stricter choice of this server, not that section's text.
- Tests: the header-name rules are committed (`oidc_header_rules_test.go`).

## v0.26.2 — unreleased

- **Correction to the v0.26.0 migration note:** it named only the issuer. An
  `http://localhost` (or `.localhost`) `jwks_url` is refused as well, for the
  same reason; name `127.0.0.1` or `[::1]` there too.
- **The plaintext NT-hash listener is checked on the address actually bound.**
  With `publish_nt_hash` and no TLS, the listener used to be accepted when the
  configured name was `localhost`. After listening, the bound address must now
  be a loopback IP (unmapped, no zone), as `go-authn/harden` `redirect.Loopback`
  requires; otherwise the listener is closed and startup is refused.

## v0.26.1 — 2026-12-07

- **Stricter JWT parsing from `go-authn/oidc` v0.12.0.** A token whose JOSE
  header repeats a member name or spells a registered one in another case, or
  whose `exp`, `nbf` or `iat` is `null`, not a number or outside years 1 to 9999,
  is refused as `invalid_token`. `"nbf": null` used to be accepted as 1970 and
  `"exp": 1e308` as a token that never expires. A PATCH here: authnd's own
  configuration and behaviour are unchanged for a well-formed issuer.

## v0.26.0 — 2026-12-07

- **An OIDC issuer or key-set URL is held to a stricter redirect rule.**
  Requires `go-authn/oidc` v0.11.0, which uses `go-authn/harden` v0.4.0 (was
  v0.2.0). The name `localhost` (and `.localhost` names) is no longer treated
  as loopback for discovery and key-set fetches, because RFC 8252 section 8.3
  advises against it and RFC 6761 section 6.3 (item 2) lets an application treat
  such names as ordinary DNS names; only an IP literal (`127.0.0.1`, `[::1]`)
  is loopback. A redirect from https to http is refused, even to a loopback
  address. **Migration:** an `oidc` block whose issuer relied on a `localhost`
  name over http must name `127.0.0.1` or `[::1]` instead. A MINOR release
  because a configuration that started before may now be refused. The rule for
  where authnd itself may listen in the clear is a separate check and is
  unchanged.

## v0.25.0 — 2026-12-06

- **BREAKING for issuers that omit claims: an access token must carry the RFC 9068
  2.2 claims.** With the default `token_type`, `iss`, `exp`, `aud`, `sub`,
  `client_id`, `iat` and `jti` are all required; a missing, empty or mistyped one
  is `invalid_token`. Before, only `iss`, `exp` and `aud` were checked.
  go-authn/bridge emits all seven. **Migration:** make the issuer emit them, or
  set `token_type = "any_unsafe_accept_id_tokens"`, which keeps the old checks.
- The opt-out value is matched byte for byte: `ANY_UNSAFE_ACCEPT_ID_TOKENS` and
  look-alike spellings (U+212A for `k`) are now refused at startup instead of
  selecting it.
- `authnd check` prints a warning line when the opt-out is set.
- README: the opt-out admits any JWT the issuer signs for the audience, not only
  ID tokens. More `typ` spellings are pinned by tests.

## v0.24.0 — 2026-12-06

- **BREAKING, security: the `oidc` block checks the token's `typ` header**
  (RFC 9068 4). New attribute `token_type`, default `at+jwt` (also
  `application/at+jwt`). Before, `typ` absent, `JWT` or `at+jwt` was accepted,
  so where `audience` was an OIDC client id, an ID token issued for that client
  bound over OAUTHBEARER as the person it names. go-authn/bridge already emits
  `at+jwt`. **Migration:** an issuer that emits `typ: JWT` access tokens has
  every bind refused after the upgrade; make it emit RFC 9068 tokens, or set
  `token_type = "any_unsafe_accept_id_tokens"` to keep the old behaviour and its
  exposure. Any other value is refused at startup.

## v0.23.1 — 2026-12-05

- **go-authn/oidc v0.9.0 to v0.10.0**: a token above 64 KiB is refused before
  any parsing, the request context is checked between candidate keys, and the
  shared JWKS fetch has its own 30 s deadline, so one slow key endpoint no
  longer holds every verification. No configuration change.

## v0.23.0 — 2026-12-04

- **go-authn/oidc v0.7.0 to v0.9.0**: a JWKS is refused above 64 keys and an
  RSA modulus above 8192 bits, so one forged token no longer costs seconds of
  verification (oidc v0.9.0); a key no longer checks tokens of another `alg`,
  and an ES key on the wrong curve for its `alg` is refused (oidc v0.8.0); the
  https-or-loopback rule on the discovery and JWKS URLs is stricter (oidc
  v0.8.1): `https:///x`, an IPv6 zone and an empty `.localhost` label are
  refused. An identity provider publishing 2048 or 4096-bit keys is
  unaffected. No configuration change.
- **go-authn/kdc v0.6.0 to v0.11.0**: kdc now refuses an AS-REQ for a person
  holding a password unless `Config.AllowPasswordDerivedAS` is set
  (go-authn/kdc#41). authnd sets it: a `kerberos` block is the explicit opt-in
  to deriving keys from passwords, as it always was. No configuration change.
- **`user` and `users` blocks take secretsource references** (go-authn/directory
  v0.27.0): `password_from`, `totp_secret_from`, `nt_hash_from`, `dsn_from`,
  `bind_password_from`. The inline values and the `*_file` spellings are
  deprecated, still work, and are logged at startup without the secret.
  **Behaviour change:** `password_file`, `dsn_file` and `bind_password_file` now
  go through `file:`, which refuses a symlink, a file owned by another user and
  one over 4096 bytes or more than one line.

## v0.20.0 — 2026-11-22

- **A reader's secrets are secretsource references.** `reader` takes
  `password_from` and `totp_secret_from` (`systemd-creds:NAME`, `file:PATH`,
  `keychain:...`; go-authn/secretsource v0.9.0 (`file:` refuses symlinks and files owned by another uid), one non-empty line, 4096 bytes
  at most). `password_file` is a **deprecated** alias of
  `password_from = "file:PATH"`, so the file now has to be readable by its owner
  alone (secretsource's rule) and a relative path is as before; `password` and
  `totp_secret` (the secret written in the configuration) still work and are
  logged at startup as deprecated. More than one of `password_from`,
  `password_file` and `password` is a configuration error, and so are
  `totp_secret` with `totp_secret_from`. The `user`/`users` blocks belong to
  go-authn/directory's `hcldir` and are not changed here. The README, the
  install guide and the unit show `LoadCredentialEncrypted=` with
  `--with-key=host+tpm2` and the re-seal recovery path.

## v0.19.0 — 2026-11-22

- **Names that differ only by case or insignificant space are one person across
  sources.** Needs go-authn/directory v0.26.0 (also go-authn/ldap v0.15.0): a
  `Set` now compares names by the LDAP equality rule of uid (`caseIgnoreMatch`),
  as `ldapdir` already did inside one source. Before, "Alice" in a later source
  and "alice" in an earlier one were two people; now the first source owns the
  person and the later spelling is left out (the person keeps the owning
  source's spelling). A name with no equivalence key (not UTF-8, empty or all
  spaces) makes startup and refresh fail instead of being compared as bytes.
- **The shadowing is logged.** At startup, and on a refresh when the list
  changes, `directory: names shadowed by a spelling an earlier source owns`
  names each shadowed spelling, its source, and the owner.

## v0.18.7 — 2026-11-21

- **Anonymous slow binds can no longer make every bind on a source answer
  `unavailable` (security audit, DoS).** The per-source cap of 64
  (`maxPendingPerSource`) counted every check from the moment it started, so 64
  unauthenticated connections doing slow wrong-password binds starved the
  legitimate ones. It now counts only checks that outlived their bind budget and
  are still running, which is what it was written to bound (a hung upstream);
  checks inside their budget are bounded by `max_connections`. The default of
  `max_connections_per_ip` is unchanged (no limit); set it where clients connect
  directly.

## v0.18.6 — 2026-11-08

- **Fewer allocations in a refresh over an LDAP upstream (go-authn/directory#42).**
  go-authn/ldap v0.12.3 keys a plain member DN from its bytes (one allocation
  instead of 17). `BenchmarkRefreshLDAP10k2k` (exact counts): 9.95 M allocations /
  651 MB per refresh with v0.12.2, 8.35 M / 573 MB now (37.6 M / 2.43 GB with
  v0.18.3). What is left is mostly the wire library on the client, the
  in-process test server (36 % and 35 % of the objects) and authnd's snapshot
  and validation (17 %).

## v0.18.5 — 2026-11-07

- **A bind against a hung upstream is answered `unavailable` (52), not
  `timeLimitExceeded` (3), on a loaded host too (#91).** The library answers 3
  at `operation_timeout` whatever the handler is doing; a bind's budget ended a
  tenth of the timeout earlier (30 ms for `"300ms"`) and a host slow to
  schedule spent that margin, so an outage of the password source read as 3.
  The margin is now a tenth of the timeout, at least 250 ms, at most half of it
  (the budget stays positive). No configuration changes. Test: the check is made
  to wake 100 ms after its budget ended (`afterBudget`); on v0.18.4 it answers 3
  every time, now 52. The goroutine count of
  `TestAHungUpstreamCannotAccumulateChecksWithoutBound` is waited for instead of
  sampled once.

## v0.18.4 — 2026-11-07

- **A refresh over an LDAP upstream allocates a quarter of what it did
  (go-authn/directory#42).** go-authn/ldap v0.12.2: the schema check of
  published entries compared every pair of `member` values, parsing both DNs
  each time; it is now a keyed lookup. `BenchmarkRefreshLDAP10k2k` (one
  `refreshTry`, 10,000 people, 2,000 groupOfNames of 50 DNs, upstream
  in-process; exact counts): 37.6 M allocations / 2.43 GB before, 9.95 M /
  651 MB now. Before, 84 % of the allocations were this check. The rest is
  split about evenly between the LDAP wire library on the client
  (go-asn1-ber, go-ldap `ParseDN`), the in-process test server (not a cost in
  production) and authnd's snapshot and publication.

## v0.18.3 — 2026-11-07

- **Returned means stopped (#18).** When a shutdown returns, the LDAP listener
  and, with a realm, both Kerberos sockets are closed and `serve()` has
  returned, so a restart under systemd can bind at once. A shutdown that
  landed before `serve()` had reached the Kerberos library returned with the
  realm's UDP and TCP sockets still open (the library learns of a socket only
  when it is served): authnd now closes the sockets it opened, and `Close`
  waits for `serve()`, which stops and waits for both transports whichever
  side ended first. `TestReturnedMeansStopped` asks the sockets themselves
  (`Accept` and `ReadFrom` return `net.ErrClosed`); re-binding the released
  port proved nothing, since another test's connection takes it.

## v0.18.2 — 2026-11-07

- **A SQL read that hangs no longer freezes the refresh for good (#87).** A
  database that accepted the connection and stopped answering (a partition
  without RST, a frozen server) left the refresh goroutine blocked in the
  query: `refreshing` stayed true and every later tick said "refresh skipped"
  until a restart, so past `max_age` everything answered `unavailable` even
  after the server came back. Every `users "sql"` block now has a
  `query_timeout` (go-authn/directory v0.20.0), by default three quarters of
  `refresh`: the read ends before `refreshOnce` gives up, the next tick runs,
  and the refresh recovers once the database answers. Set `query_timeout`
  in the block to change it; `"0"` is no limit. With `refresh = "0"` the
  library's default of 30 s applies. Behaviour change: a single query slower
  than the deadline now fails.
- Dependencies: go-authn/directory v0.19.0 to v0.20.0.

## v0.18.1 — 2026-11-07

- **A startup that times out names which SQL source it was opening.** The
  message read `opening sql did not answer`, the same for every `users "sql"`
  block, so with two databases (or one among LDAP upstreams) it did not say
  which. It now reads `opening sql pgx (dsn_file /etc/authnd/pg.dsn) did not
  answer`: the driver and the file that holds the DSN, never the DSN.
- Tests: chaos against a real PostgreSQL (#73), on a disposable cluster that
  the tests `initdb` themselves -- server stopped during a refresh, connection
  reset mid-query, a listener that never answers, Kerberos during an outage.
  They skip without the server binaries; `AUTHND_REQUIRE_PG=1` makes a skip a
  failure (set on the Linux lane).

## v0.18.0 — 2026-11-06

- **A password check against an upstream is cancelled, not only bounded.**
  `within()` could answer when the bind's budget ended but not stop the
  check: `Identity.Verify` takes no context, so the goroutine and the upstream
  connection lived until the upstream let go (go-ldap has no default timeout:
  for ever, against an upstream that never answers). The bind and the password
  factor now use `Identity.VerifyContext` (go-authn/directory v0.19.0), which
  closes the upstream connection when the context ends. 400 binds against a
  hung upstream: 1620 goroutines held (v0.16.2), 257 (v0.17.0), **4**. The cap
  of 64 pending checks per source stays, for sources that cannot be cancelled.
- The name folds come from go-authn/oidc v0.7.0 (`EqualASCIIFold`,
  `ASCIILower`): one implementation, no copy in authnd.
- Dependencies: go-authn/directory v0.18.0 to v0.19.0, go-authn/oidc v0.6.1 to
  v0.7.0. No configuration change.

## v0.17.0 — 2026-11-06

Second-pass security audit. **Breaking: `max_age` now has a default.**

- ⛔ **`max_age` defaults to ten minutes** (at least ten `refresh` periods),
  where it was unlimited: a person removed from a source that then became
  unreadable kept binding for as long as the outage lasted, so revocation
  failed open. Past `max_age` searches, people's binds and password changes
  answer `unavailable` (52). `max_age = "0"` is now accepted and means no
  limit, on purpose; with `refresh = "0"` the default is no limit.
  **Upgrade:** if a source can be down for longer than ten minutes and you
  prefer stale data to refusing, set `max_age` to what you can tolerate, or
  `"0"`. `check` and the log say when data is too old.
- **Unicode case folding no longer binds a different person.** The token bind
  looked a name up with `strings.EqualFold`; `oidc.ScopedName` folds ASCII
  only, so `Kate@univ-a.example` (Kelvin sign, a different account at the
  issuer) bound as `kate`. The lookup and the authzid comparison now fold
  ASCII only.
- **A hung upstream cannot pile up checks:** at most 64 outstanding checks
  per source; past that a bind is answered `unavailable` at once. Measured:
  400 binds against an upstream that never answers left 1620 goroutines held,
  now 257.
- Dependencies: go-authn/ldap v0.12.0 to v0.12.1 (a bind abandons the paged
  searches in progress, RFC 4511 4.2.1).

## v0.16.2 — 2026-11-06

Security: **a Kerberos request no longer reads the backends.**

- ⛔ The realm looked people up through the set of sources, so every AS-REQ
  and TGS-REQ — an unauthenticated AS-REQ over UDP included — ran the whole
  people query of every `users` SQL source and a dial and subtree search of
  every `ldap` upstream. One datagram from anybody read every backend in full.
  The realm now reads the snapshot LDAP binds read, with one map lookup
  (go-authn/kdc v0.6.0 `Finder`). Witness: with the people table dropped after
  startup, v0.16.1 answers `KDC_ERR_SVC_UNAVAILABLE` and v0.16.2 still finds
  the person.
- **`max_age` now holds for Kerberos**: past it, the realm answers
  `KDC_ERR_SVC_UNAVAILABLE`, as LDAP answers `unavailable`. Before, the realm
  ignored it.
- What changes for a deployment: a person removed from a database stops
  getting tickets within one `refresh` period (60 s by default), like LDAP
  binds — no longer at the next request. A password changed through authnd is
  seen at once, as before.
- go-authn/kdc v0.5.0 to v0.6.0.

## v0.16.1 — 2026-11-06

- **`kerberos { listen = "host:0" }` gets one port for UDP and TCP.** It got
  two (one listen each on port 0), so a `krb5.conf` naming the KDC reached
  only one transport. The UDP port the kernel gives is held while TCP is bound
  on the same number; the startup line names that port instead of `:0`.
- Tests: a KDC under test no longer listens on a port picked, released and
  named beforehand. Such a port is free only until another connection takes it,
  and `TestKerberosSeesAPasswordChangedOverLDAP` failed on `main` with `tcp …
  address already in use`; the tests now start the realm on port 0 and read
  the port it got.

## v0.16.0 — 2026-11-05

Security audit 2026-11-05. **Breaking for a deployment with an `oidc` block.**

### A token's name must be scoped: `oidc { domains = [...] }` is required

Behind a federation proxy (eduGAIN through MyAccessID, eduTEAMS, a Keycloak
broker) one issuer vouches for people of many institutions. The server mapped
an unscoped `preferred_username` straight onto directory names, so any
institution's "alice" bound as the local alice.

- `oidc { domains = ["univ-a.example"] }` lists the scopes the issuer may
  assert. The token's name must be exactly one `local@scope` of one of them
  (go-authn/oidc `ScopedName`); an unscoped name, another institution's, or one
  with two `@` is refused. **The server does not start with an `oidc` block and
  no `domains`.**
- `oidc { local_domain = "univ-a.example" }` (optional, one of `domains`): the
  scope whose people are published here under their bare local part. Other
  scopes are looked up as the whole `local@scope` name.
- Dependencies: go-authn/oidc v0.4.3 to v0.6.1 (a name with more than one `@`
  is refused), go-authn/directory to v0.18.0 (two entries sharing a uid in one
  source are an error at startup and refresh, not a silent pick).

Upgrade: add `domains = ["<your domain>"]` to the `oidc` block, and set
`username_claim = "eduperson_principal_name"` (or whichever claim your issuer
fills with `local@scope`); if your directory names are bare (`alice`), add
`local_domain = "<your domain>"`. A token whose name is unscoped (a plain
`preferred_username`, `sub`) can no longer bind: configure the issuer to
release a scoped claim. Look for repeated uids in an LDAP upstream before
upgrading: `ldapsearch -b <base> '(uid=*)' uid`.

## v0.15.1 — 2026-11-02

Kerberos, from go-authn/kdc v0.4.3 to v0.5.0. No configuration change.

- **A retransmitted Kerberos request gets the reply it already had** (MIT's
  lookaside, ported): a client that lost a UDP reply and sends the same bytes
  again is answered at once, without the directory being read again. Entries
  last two minutes, 10 MiB in all; an error is never stored, so a client told
  the KDC is unavailable is served afresh once the directory is back.
- **A directory outage is never a wrong password on the KDC** (#74): it is
  `KDC_ERR_SVC_UNAVAILABLE` on AS and TGS, also for a correct password, so it
  cannot count against a lockout. An `ldap` upstream is never asked by
  Kerberos at all: its people are verifiers, and Kerberos needs the key, so they
  get `KDC_ERR_NULL_KEY`. Pinned by tests in go-authn/kdc; no code change here.
- Dependencies: golang.org/x/net v0.61.0 to v0.62.0.

## v0.15.0 — 2026-11-01

Availability and security, for production. Builds on go-authn/ldap v0.12.0 and
go-authn/directory v0.17.0. New configuration keys, all optional; **two of the
defaults change behaviour** (see below).

- **An upstream outage is `unavailable` (52), never `invalidCredentials`
  (49).** A password check against an `ldap` source whose connection is
  refused, reset, cut mid-bind, answers busy/unavailable/other, or does not
  answer within `operation_timeout` used to be reported as a wrong password. It
  now is not, for the simple bind, the old password of a password change and
  the password factor of an `mfa` bind. A wrong password is still 49. The
  cause goes to the log, not to the client. (#68)
- **Connection and operation limits** (#67): `max_connections` (default
  **4096**; was unlimited), `max_connections_per_ip` (default none),
  `operation_timeout` (default **30s**; was none). A connection over the cap is
  sent busy and closed; an operation still running at the deadline is answered
  `timeLimitExceeded`, even when its handler is blocked. `authnd check` prints
  them. Set `max_connections = 0` or `operation_timeout = "0"` for the old
  behaviour.
- **Startup against a slow source is bounded** by `startup_timeout` (default
  60s, `"0"` for none): the error names the stage and the source. (#68)
- **The TLS certificate is read again** when `cert_file`/`key_file` change
  (checked on the first handshake after 5 s) and on SIGHUP; a pair that does
  not load keeps the served one and is logged once. (#68) The files are
  identified by the SHA-256 of their content, not by size, modification time
  and inode, which can collide for a same-size pair rewritten within one
  timestamp tick; a clock stepping back also triggers a look.

Chaos run for this release (tests in `limits_test.go`, `certs_test.go`): a
flood of 200 connections over a cap of 20, a source that never answers (40
concurrent binds all answered 52 within the deadline, goroutines back to
baseline), an ldap upstream reset or killed mid-bind, a certificate replaced by
garbage, by nothing, by half a renewal. PostgreSQL is not covered; see the pull
request.

CI only (also in this release). The toolchain now comes from go.mod
(`go-version-file`, where several jobs each named `1.27.3`) and a
`govulncheck ./...` job fails the build on any finding.

## v0.14.1 — 2026-10-31

Performance only; same behaviour, same entries. A refresh no longer grows with
groups x membership rows. v0.14.0 read each group's members, attributes and
classes with a scan of the memberships each time (3 scans per group), so a
site with a few thousand groups would not have finished a refresh inside the
60 s period, and with `max_age` it would have stopped answering. authnd now
builds on go-authn/directory v0.16.0 (`Set.Frozen`): each source is read once,
in bulk, and the groups are answered from memory with the same merging.

Exact allocations and times of one refresh, one core (`-cpu 1`), Apple M4 Max.
The machine's load was 17 to 67 for the "before" and 17 to 21 for the "after",
so the times are only the order of magnitude; the allocation counts are exact:

| fixture (SQLite) | v0.14.0 | v0.14.1 |
|---|---|---|
| 500 people, 200 groups of 50 | 1.87 s, 39,959,235 allocs, 947 MB | 0.155 s, 3,095,482 allocs, 188 MB |
| 10,000 people, 2,000 groups of 50 | 391.5 s, 6,373,736,235 allocs, 134 GB | 1.60 s, 31,198,460 allocs, 1.9 GB |

The 10,000 / 2,000 refresh was six and a half periods before and is 2.7 % of
the default period now: a margin of 37 times. Allocations fall by 13 and 204
times. (`BenchmarkRefresh`, `BenchmarkRefresh10k2k`.) The remaining cost is
reading 100,000 membership rows and publishing 12,000 entries.

## v0.14.0 — 2026-10-31

### Changed

**v0.13.4 required a restart for any change to a group, and it should not
have: a member removed from a database kept the access until somebody
restarted authnd. v0.14.0 restores timely revocation.** Every source, people
and groups, is read again every `refresh` (default `60s`; `refresh = "0"` is
v0.13.4's behaviour, read once at startup). Before v0.13.4 groups were read at
every search, which is what made a search cost 4.13 s on the 500 people / 200
groups fixture; the refresh keeps the revocation and not the cost.

- **A new snapshot per refresh, built off the serving path.** The people and
  groups of every source are read, held to the same checks as at startup
  (schema, content rules, the 3 MiB entry cap, a group block naming somebody
  who is not served, the groups-listing refusal), and swapped in whole. A search
  loads one snapshot and answers from it to the end: it never sees half of a
  refresh.
- **A refresh that fails changes nothing.** A source error, a query error or a
  refusal that would refuse startup keeps the last good snapshot, and is logged
  once per failure streak with the source named (and once when it works again).
  There are no metrics in authnd, so there is no counter. What is left out of
  the directory (an entry that fails the schema, an attribute dropped) is
  logged again only when that set changes. The tree (suffix, `ou=people`,
  `ou=groups`, the structure rules) is configuration and is not re-read.
- **`max_age`** (unset by default: never refuse). When the served data is older
  than `max_age` because refreshes keep failing, searches, binds of people and
  password changes answer `unavailable` (52) instead of stale data. Readers (a
  configuration entry), the root DSE and cn=Subschema keep answering. An
  OAUTHBEARER bind answers `invalid_token`. Set it where revocation matters.
- **A password change goes through the same swap.** A refresh that read the
  sources before a password was written reads them again rather than put the
  old password back; it gives up after three tries and the next period tries
  again. A password write does not make the data look fresh.
- **Bounded.** A refresh never overlaps the previous one (it is skipped and said
  once), and gives up waiting for a slow source after one period; serving never
  waits for either.

Measured (Apple M4 Max, load 11 to 15: not a reliable machine, so only the
order of magnitude): a refresh of 500 people and 200 groups of 50 on SQLite
(`BenchmarkRefresh`) takes about 2 s of one core, nearly all of it
go-authn/directory asking for each group's members, attributes and classes with
a scan of the memberships each time (fixed in v0.14.1, above). A search takes
0.5 ms (`BenchmarkSearchWithGroups`); with refreshes running back to back, the
worst case, 11 ms (`BenchmarkSearchDuringRefresh`). Publishing 10,000 people is
unchanged (`BenchmarkPublish10k`, 68 ms with the rules, 39 ms without).

## v0.13.4 — 2026-10-31

A chaos pass: faults injected into the schema files, the database, the wire.
Four defects found and fixed; nothing a correct deployment has to change.

- **Groups are read once, at startup, like the people** (changed again in
  v0.14.0: they are read every `refresh`). Every search used to run
  the groups queries again -- several full scans per group -- so one search over
  500 people and 200 groups of 50 took 4.13 s on SQLite (`BenchmarkSearchWithGroups`,
  Apple M4 Max) and now takes 1.2 ms, and a reader asking in a loop could keep a
  database busy. A groups query that failed in the middle of a search left the
  group out of an answer that still said Success: people from the startup
  snapshot, groups from "now", the broken half silently missing, and a client
  that reads a missing group as "nobody is in it" revokes access. A change to a
  group in a database is now picked up by a restart, as a change to a person
  always was (README, "Sources are read once").
- **A source that cannot be read refuses startup and `check`**, naming the source
  and the group: a groups query that does not run, or one of several sources
  down. `directory.Set.GroupNames` keeps the groups the sources that answered
  named and drops the error of one that did not, so a second database that was
  down was a smaller directory with nothing saying so; authnd now asks each
  source for its own list.
- **The publication is built once per set of people**, not once per search; a
  password change builds it again.
- **An entry too large to send is not published.** A 10 MB attribute value in a
  database row made an entry past the 4 MiB message go-authn/ldap accepts, which
  OpenLDAP's client and the library's own refuse to read -- and the refusal took
  the whole search. The entry is withheld, as one that fails the schema is, and
  said at startup and by `check`.

Held, with a test: a schema file truncated at every byte offset (a SUPANN-sized
one, `rules.schema`, `example.schema`, `example.ldif`: 17,000 offsets) is refused
naming the file or builds a shorter schema, never panics, never half-loads; a
schema file removed or halved between `check` and the start is refused; a corrupt
database, a NULL name, invalid UTF-8, a removed database file; 300 idle
connections, BER lengths up to 2^32-1, filters nested 20,000 deep.

Open: no cap on the number of connections (go-authn/ldap), no operation timeout
that reaches a blocked source (go-authn/directory has no context). See the
issues of this repository.

Also in this release, a correction to the v0.13.3 entry below, text only. As first written it compared
v0.13.3 with a v0.13.2 of 1,100,039 / 720,036 allocations, 45.4 / 26.5 MiB and
70 / 38 ms (-12 % / -4 %). That baseline was not the v0.13.2 tag: it was run
with the v0.13.3 source and only `go.mod` pinned to ldap v0.11.2. The tags,
built from clean clones, give 1,280,040 / 850,036 allocations for v0.13.2 and
970,039 / 690,036 for v0.13.3: -24 % and -19 %. The tag v0.13.3 and its code are
unchanged; the table below is the corrected one.

## v0.13.3 — 2026-10-30

Performance only; nothing a deployment has to change, and the same entries are
published (a test holds a digest of every published entry, attribute, dropped
attribute and left-off class of 400 people and groups, with and without the
rules, that v0.13.2 produced).

authnd builds with `ldap` v0.11.3 (`GoverningStructureRule` reads only the types
of the RDN, the DN parser uses one buffer), and asks `schema.Validate` once for
an entry that `unmet` has just checked and `validated` is about to check again:
the entry has not changed, and Validate depends on the schema and the entry
alone. `BenchmarkPublish10k` (10,000 people, `-cpu 1`, Apple M4 Max), the
tags v0.13.2 and v0.13.3 built from clean clones (the table was corrected after
the release, see Unreleased):

| | v0.13.2 | v0.13.3 |
|---|---|---|
| with the rules: allocations | 1,280,040 | 970,039 (-24 %) |
| with the rules: memory | 54.8 MiB | 42.6 MiB |
| without rules: allocations | 850,036 | 690,036 (-19 %) |
| without rules: memory | 33.7 MiB | 25.7 MiB |

Times of v0.13.3, five interleaved runs of ten iterations at a load average of
4.8: about 65.8 ms with the rules and 36.0 ms without. v0.13.2 was not timed at
a load below 9 (indicative, at a load of 17 to 21: about 92 ms with the rules
and 57 ms without).

What the rules still cost per person: the entry of the benchmark carries a
description that the content rule precludes, so the rules path validates it
twice (once before, once after dropping the attribute) where the path without
rules validates it once, builds a `ValidationError` with its message, and holds
the entry to the structure rules (a second read of its DN). Dropping the
attribute and asking again is the behaviour the content rule is documented to
have, and it is not changed here.

## v0.13.2 — 2026-10-29

Performance only; nothing a deployment has to change, and the same entries are
published.

authnd builds with `ldap` v0.11.2: `Validate` makes 12 allocations for a ten
attribute entry instead of 76 (lookups without a lower-case copy, descriptions
not split and re-joined, in-place buffers instead of maps and appended slices).
`BenchmarkPublish10k` (10,000 people, `-cpu 1`, `-benchtime 3x`, Apple M4 Max):

| | v0.13.1 | v0.13.2 |
|---|---|---|
| with the rules of `testdata/rules.schema`: allocations | 3,640,042 | 1,280,038 (-65 %) |
| with the rules: memory | 102.5 MiB | 54.8 MiB (-47 %) |
| without rules: allocations | 2,390,036 | 850,036 (-64 %) |
| without rules: memory | 65.4 MiB | 33.7 MiB (-48 %) |

Against v0.13.0 (4,160,044 and 2,650,036 allocations) that is -69 % and -68 %.

Times, five interleaved runs of ten iterations each at a load average of 8 to
11 (a little above the 9 that is trusted): the run with the rules went from
about 158 ms to about 90 ms, the run without from about 100 ms to about 55 ms.
The allocation counts do not depend on the load.

## v0.13.1 — 2026-10-28

Performance only; nothing a deployment has to change, and the same entries are
published.

authnd builds with `ldap` v0.11.1: string matching rules prepare printable
ASCII values (RFC 4518, 2.1 to 2.4 are the identity on them) without the
`x/text` transform round trips, and the DN parser allocates less. Measured with
`BenchmarkPublish10k` (10,000 people, `-cpu 1`, `-benchtime 3x`, Apple M4 Max):

| | v0.13.0 | v0.13.1 |
|---|---|---|
| with the rules of `testdata/rules.schema`: allocations | 4,160,044 | 3,640,042 (-12.5 %) |
| with the rules: memory | 147.5 MiB | 102.5 MiB (-31 %) |
| without rules: allocations | 2,650,036 | 2,390,036 (-9.8 %) |
| without rules: memory | 88.0 MiB | 65.4 MiB (-26 %) |

Times were taken at a load average of 10 to 16 and are not reliable: the run
with the rules went from about 194 ms to about 157 ms, the run without from
about 123 ms to about 100 ms, one run of three iterations each. The allocation
counts do not depend on the load; a time on a quiet machine is not yet
published.

## v0.13.0 — 2026-10-26

### DIT content rules, name forms and DIT structure rules, enforced

authnd builds with `ldap` v0.11.0, which reads, builds and enforces the three
kinds of definition RFC 4512 §4.1.6 and §4.1.7 define. `schema_files` (the
`.schema` keywords `ditcontentrule`, `nameform`, `ditstructurerule`, and the
LDIF attributes `olcDitContentRules`, `dITContentRules`, `nameForms`,
`dITStructureRules`) and `schema {}` blocks (`dit_content_rule`, `name_form`,
`dit_structure_rule`) accept them. A file that redefines one is refused, even
word for word, as for every other definition. `cn=Subschema` publishes them.

**Content rules shape each entry** (data), for the entry's structural class:

- an auxiliary class the rule's AUX does not list -- declared, or one authnd
  derives (posixAccount, ldapPublicKey, sambaSamAccount, uidObject) -- is left
  off that entry, with the attributes only it allowed (and the sshPublicKey,
  sambaSID and sambaNTPassword authnd would add for it); a declared class
  whose superclass is left off goes too;
- an attribute the rule's NOT names is dropped, whoever gave it;
- a type the rule's MUST names that the entry lacks leaves the entry out: the
  rule applies to the entry as a whole.

Each is said at startup and by `check`. Without a content rule, auxiliary
classes are allowed, as slapd allows them.

**Structure rules hold the tree** (configuration). With at least one active
DIT structure rule, authnd walks its tree at startup and in `check`: the
suffix (`base_dn`, given the class its RDN names: dc a domain, o an
organization, ou an organizationalUnit, c a country, l a locality),
`ou=people` and `ou=groups` (organizationalUnits), and the RDN attribute it
names people (`uid`) and groups (`cn`) by. A container no rule places, a
suffix of another kind, a name form that refuses `uid` or `cn`, or a container
under which nothing authnd publishes could be placed **refuses startup**,
naming the DN, the rule or name form, and the clause. A person or group whose
structural class -- which depends on its data, an `sn`, a `gidNumber` -- has
no rule under its container is left out and said. With no active structure
rule, nothing changes.

### Breaking

- None for a schema without rules: a configuration that started on v0.12.4
  could not hold a content rule, name form or structure rule (v0.12.4 refused
  all three), so its schema and its entries are the same here. The one
  exception: a `schema {}` block string that is not valid UTF-8 (an overlong
  encoding HCL lets through) started on v0.12.4 and is now refused, because it
  could not be published as it was written.

### Performance

Publishing 10,000 accounts makes 416 allocations per entry with the rules of
`testdata/rules.schema` against 265 without (`BenchmarkPublish10k`; this
includes dropping a precluded description and validating again). The times,
192 ms against 118 ms, were measured at a load of 8 to 14 and are not a ratio
to trust.

## v0.12.4 — 2026-10-26

### cn=Subschema: no page-layout whitespace inside RFC 2307 DESC values

The DESC values of 13 RFC 2307 definitions in `cn=Subschema` carried the
indentation of the RFC's page layout, e.g. `DESC 'An integer uniquely
identifying a user in an         administrative domain'` for `uidNumber`. They
are now one line with single spaces, as in the RFC text and OpenLDAP's
`nis.schema`. The 6 attribute types are `uidNumber`, `gidNumber`,
`ipHostNumber`, `ipNetworkNumber`, `ipNetmaskNumber` and `macAddress`; the 7
object classes are `ipService`, `ipProtocol`, `oncRpc`, `ipHost`, `ipNetwork`,
`ieee802Device` and `bootableDevice`. authnd now builds with `ldap` v0.10.2.
Only the text of DESC changes; no OID, name, syntax or rule does. A client that
caches the subschema picks the new text up the next time it reads it.

## v0.12.3 — 2026-10-26

### Schema loading no longer stalls on a huge schema file (denial of service)

`schema_files` are read at startup with `schema.Read` from
`github.com/go-authn/ldap`. Up to v0.10.0 that parser was quadratic on
continuation lines: a 4 MiB schema file of short continuation lines took about
three minutes (139.6 GB allocated for 1 MiB), so a hostile or oversized schema
file stalled startup. authnd now builds with `ldap` v0.10.1, where `Read` is
linear, no longer copies and splits the whole file to inspect its first line,
and the strict parser is about 2.6x faster (147 allocations instead of 498 on
`cosine.schema`, measured on a loaded machine). `schema.Format` also folds
lines over 2000 bytes, which slapd and `Read` refuse. Upgrade if you load
schema files you do not control.

## v0.12.2 — 2026-10-26

### Release binaries keep their symbol table

Release binaries are linked with `-ldflags="-w"` instead of `-s -w`. Per
`go doc cmd/link`, `-s` omits the symbol table and debug information, `-w`
only the DWARF symbol table. With the symbol table stripped,
`govulncheck -mode binary` cannot tell which functions are present and falls
back to module level, reporting vulnerabilities in code that is not linked
(a false positive: GO-2026-5932, x/crypto/openpgp). With it kept, the scan is
precise. Cost, measured on darwin/arm64 with go1.27.3: 18.8 MB to 20.5 MB
(+9%).

## v0.12.1 — 2026-10-25

### Schema refusals come from go-authn/ldap's typed BuildError

- A `schema_files` file or `schema` block that does not build is refused at
  the position go-authn/ldap v0.10.0's `*schema.BuildError` carries -- the
  line (and column) where the definition starts -- and the message now ends
  with the kind of refusal (`unknown reference`, `duplicate OID`, `kind
  violation` ...). A duplicate says where its first definition is, a
  redefinition which standard file or which line of an earlier file holds
  the original. Nothing reads ldap's message sentences or re-reads the file
  any more, so a change of wording there cannot misplace the line.
- Positions gain a column: `site.schema:6:` becomes `site.schema:6:1:`.
- `the name "x" is given to two object classs` reads `object classes`.

## v0.12.0 — 2026-10-25

### ⛔ Security: built with Go 1.27.3 (GO-2026-6809)

authnd verifies certificates (`x509.Certificate.Verify`, reached from
`main` per `govulncheck`), and Go 1.27.2's crypto/x509 did not distrust the
compromised intermediate certificates GO-2026-6809 names. v0.11.1's release
binaries were built with 1.27.2 and are affected. The release workflow now
builds with 1.27.3, and the `go` directive is 1.27.3, so `go install`
switches to the fixed toolchain by itself. `govulncheck` under 1.27.3: no
vulnerabilities.

### Site schemas, and auxiliary object classes a source declares

- `schema_files = [...]` loads OpenLDAP `.schema` and cn=config LDIF files as
  published (go-authn/ldap v0.9.0's slapd-compatible readers), on top of the
  standard schema, and serves them at `cn=Subschema`. A file that does not
  build refuses startup and `check` with the file and the line.
- ⛔ A file that **redefines** a definition already there -- the standard
  schema's, Samba's, an earlier file's -- is refused, even word for word, as
  slapd refuses it ("Duplicate attributeType", `servers/slapd/at.c`, `oc.c`).
- `schema { ... }` holds site-local definitions in go-authn/ldap's hclschema
  shape. Values must be literals (no `${...}`, `%{...}`, variables or
  functions); errors name the configuration's own line and column.
- go-authn/directory v0.15.0: `object_classes` / `group_object_classes` in
  `users` blocks and `object_classes` in `user` and `group` blocks declare
  auxiliary classes. Each is checked at startup and by `check`: defined,
  AUXILIARY, and not one authnd derives itself; otherwise startup is refused,
  naming the block, its position and the class.
- A declared class is published with its superclasses (RFC 4512 §3.3), and the
  attributes it allows are kept instead of dropped. A person or group missing
  one of its MUSTs is published without it, its attributes are dropped, and
  both are reported. Nothing is inferred: without a declaration, nothing
  changes.
- The startup log and `check` list the schema files and schema blocks loaded
  (what each adds), what each source declares, the classes left off per
  person, and **groups for which two sources declare different classes**
  (directory publishes the first list and ignores the rest silently).
- Schema files must be regular files of at most 4 MiB, read once at startup.

## v0.11.1 — 2026-10-18

- The startup line names only the sources somebody is served from. With no
  `user` block it read "serving 5 people from the configuration file, then a
  sqlite database": the configuration file is always in the set, because a
  password change is written there, but it served nobody.
- This file: v0.11.0 shipped with its section still headed "Unreleased".

## v0.11.0 — 2026-10-18

### ⛔ Breaking for v0.10.x configurations: `publish_nt_hash` needs a `samba` block

`publish_nt_hash = true` without a `samba` block is **refused at startup**
(and by `authnd check`). v0.10.x served that configuration. Add the domain the
people's `sambaSID` belongs to:

```hcl
publish_nt_hash = true
samba {
  domain_sid           = "S-1-5-21-..."   # the SMB server's: `net getlocalsid` prints it
  algorithmic_rid_base = 1000             # optional; Samba's default
}
```

`sambaNTPassword` belongs to Samba's `sambaSamAccount`, whose MUST is `uid` and
`sambaSID`, and no other class allows it. A person's `sambaSID` is their own
`sambaSID` attribute, or `domain_sid`-(2 × `uidNumber` + `algorithmic_rid_base`),
Samba's algorithmic mapping. A person with neither is published without
`sambaNTPassword`, and `check` and the startup log name them.

Refused rather than served differently: the v0.10.x entry cannot pass the
schema, and the two ways of carrying on -- dropping the attribute, dropping the
person -- would each take SMB away from somebody with nothing on the console.

### Standard-schema entries, held to the schema served at `cn=Subschema`

- People are an `account` (no `sn`) or an `inetOrgPerson` with every
  superclass, plus `posixAccount` when `uidNumber`, `gidNumber` and
  `homeDirectory` are all given, `ldapPublicKey` with SSH keys,
  `sambaSamAccount` with a published NT hash, and `uidObject` always. They were
  `top, person, posixAccount` whatever they had.
- Groups are a `posixGroup` with a `gidNumber`, a `groupOfNames` (`member`
  DNs) without one, and an `organizationalRole` when also empty. They were all
  `posixGroup`s, most without the `gidNumber` it requires.
- ⛔ A consumer filtering on `(objectClass=posixAccount)` no longer sees a
  person without the POSIX trio, and one filtering on
  `(objectClass=posixGroup)` no longer sees a group without a `gidNumber`
  (go-authn/directory's ldapdir up to v0.13.0, and so go-fileshare until it
  requires directory v0.14.0, whose defaults read `account`, `uidObject` and
  `groupOfNames`).
- go-authn/directory v0.14.0: authnd's own `users "ldap"` source has those
  wider defaults too.
- A descriptive attribute no class of the entry allows is dropped, and the
  entry published with the rest; the startup log and `check` name it. An entry
  that still fails `schema.Validate` is not published.
- The root DSE names `cn=Subschema`, which is answered; filters use the
  schema's matching rules, so `(uidNumber>=1000)` compares integers.
- `user` and `group` blocks take `attributes = { ... }`.
