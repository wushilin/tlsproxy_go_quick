# Changelog

## Unreleased

- `basic_auth`: a sign-in gets a session cookie,
  `__Host-tlsproxy-basic-<hash>`, one per group, and a request without the
  password is signed in by it. Chrome and Safari on iOS leave the password
  off WebSocket handshakes, favicons and pages restored after the app was in
  the background, so they asked for it again and again (a WebSocket demo
  behind basic_auth did on every visit). The cookie lasts for the browser
  session, ends at a restart of the proxy, with a changed password, or when
  the user is disabled, expires or is removed, and is not passed to the
  backend.

## v1.10.1

- Console: trailing line breaks in `$CONSOLE_PASSWORD` are dropped. A
  password read from a file (`$(cat secret)`, or a supervisor's file
  reference) kept the file's newline, so the password as typed was always
  wrong. Spaces are still part of the password.

## v1.10.0

- A serve entry's reverse proxy can go through a pf-simple tunnel:
  `target: relay://<endpoint>` is plain HTTP through it,
  `relay+ssl://<endpoint>` TLS. `tls_verify` applies to `relay+ssl://` as
  to `https://` (`false` = skip verify); the certificate is checked
  against the Host sent on (`force_host`, else the client's), which is
  also the SNI. `relay+ssl://` can use HTTP/2.
- A target naming an endpoint that does not exist, a malformed relay
  target, or `tls_verify` on a plain `relay://` target fails the config
  load, so the console refuses to save it.
- Console: the reverse proxy's target field offers the endpoints in both
  forms and says what the target means or why it would not save; the
  verify checkbox shows for `relay+ssl://`. The Relays page counts serve
  entries as uses: they show under "used by", keep the endpoint from
  being deleted, and follow a rename.

## v1.9.0

- Access log: every connection gets one `access` record when it ends,
  whatever happened to it: passed through, terminated, served, relayed,
  denied, rejected before its ClientHello, or an ACME challenge. Every
  HTTP request the proxy answers itself (served rules, the port 80
  redirect) gets one too. Records are on by default and go with the
  activity stream (stdout). `logging:` gets `access` (stdout, stderr, off
  or a file of its own, rotated like the others), `access_format` (logfmt
  or json), `access_tag` (`node=` on every record; `hostname` for this
  machine's name) and `verbose` (default true; false drops the
  accepted / route / connected / closed lines).
- Failures on the upstream side (a target that can't be reached or
  written to, a failed PROXY protocol header to the backend) now go to the
  error stream (stderr). A client's own failures stay in its access record.
- `server_signature` in `global`: what the proxy calls itself, the same
  for every rule. It sets the `Server` header of everything it answers,
  redirects or reverse-proxies (replacing the backend's) and the footer of
  directory listings. `none` sends no `Server` header and names nothing.
  Requests to reverse_proxy backends carry it in `Via` and
  `X-Forwarded-By`. The default, `tlsproxy_go_quick`, changes nothing.
- Fix: reverse-proxied responses carried the `Server` header twice.

## v1.8.0

- pf-simple 0.16.3. An exchange's hub may be at a path of its own: give
  the path in `hub`, e.g. `hub: https://gate.example.com/xzfe-aeeg-e2da/`.
  With no path it is `/pf`, as before. The console's exchange Check now
  asks the hub at that path (it always asked `/pf`). If nothing answers
  there, it says the hub may be at another path.
- pf-simple 0.16.2: when one side of a relayed connection half-closes and
  then fails, the other side now gets the failure's reason instead of a
  clean finish or an idle timeout.

## v1.7.0

- Relay targets: `target: relay://<endpoint>` connects through a tunnel of
  a pf-simple relay hub (0.16.0 or later), over QUIC, instead of to a
  host:port. Two new sections: `exchanges` (the hubs: `hub`, optionally
  `ca_file`) and `endpoints` (the tunnels on them: `exchange`, `word`,
  optionally `client_token`). Passthrough, termination with a plaintext or
  TLS upstream, `proxy: v1 | v2` and speed limits all work through it; the
  serving side may use QUIC or WebSockets. One QUIC connection per
  endpoint, kept across reloads while its settings stay the same.
- The console's new Relays page adds, edits, renames (where used, too),
  deletes and checks exchanges and endpoints; words and client tokens are
  never sent back to the browser. The rule editor offers the endpoints as
  a target. Built on pf-simple's `pfrelayquic` SDK (adds quic-go; the
  binary grows by about 2 MB). Tested against pf-simple's own hub, built
  from the pinned version.
- New endpoint names (added or renamed to in the console) are letters,
  digits and `_+-`, so `relay://<name>` reads like an address. Names already
  in a config still load and can be edited.
- `identity_secret` on a serve entry: the X-OIDC-Assertion secret written in
  the entry (`identity_secret_file` still names a file instead). The
  console's rule editor takes it as a field, with Show, Copy and Generate
  (made in the browser), and masks it in a rule's preview; it no longer
  writes secret files.
- pf-simple 0.16.1, with the Go QUIC SDK's review fixes. A client's QUIC
  connection window starts at 16 MiB, so stalled streams no longer block
  the hub's answers and opens. Closing a stream after our eof no longer
  discards data already written. Close and reconnects follow the caller's
  context.
- TLS top-up: each read gets its own deadline, rather than one deadline for
  the whole loop, so the records waiting in the socket are all read when
  reads are slow (seen on Windows).

## v1.6.0

- Sign-in with OpenID Connect for serve entries: `oidc: <name>` names an
  item of the new `oidc` section (issuer, client id and secret), and a
  browser signs in there first: authorization code with PKCE, the ID
  token's signature and claims checked, the session in an encrypted cookie
  for `session` (default 8h). Tested against rust-oidc (an optional test,
  `RUST_OIDC_BIN`); any OpenID provider should work.
- The proxy authenticates to the provider with a client secret
  (`client_secret_basic`, or `_post` when that is all it offers) or a
  certificate: `client_certificate` and `client_key` send a
  `private_key_jwt` assertion (RS256, the thumbprint as `x5t`), as rust-oidc
  and Entra accept.
- Per serve entry, `require_mfa` (stepping up at the provider, asking for
  `mfa_acr_values`), `require_groups` and `require_roles` (any one of each,
  else 403).
- A target gets who signed in as `X-Forwarded-User`, `-Email`, `-Groups`,
  `-Roles` and `-Mfa`; these are removed from what clients send, on every
  serve entry. A `basic_auth` user is sent as `X-Forwarded-User` too.
- `identity_secret_file` on a serve entry: the target also gets
  `X-OIDC-Assertion`, a JWT signed with that entry's secret (HS256, 60 s)
  saying who signed in (user, email, groups, roles, MFA, the client's
  address, the request), so it can trust it even if something else can
  reach it. The console's rule editor generates the secret.
- `/.tlsproxy/oidc/logout` signs out, through the provider's end-session
  endpoint.
- `groups_claim` and `roles_claim`: where a provider puts groups and roles
  (a claim name, or a dotted path: Keycloak's `realm_access.roles`).
- `tlsproxy config.yaml --test-oidc [name...]`, and **Check OIDC** on the
  console's Config page, check each oidc item against its provider without
  signing anyone in: discovery, signing keys, what it supports, and the
  client's secret or certificate at the token endpoint.
- Counters of rules and listeners a reload removes are dropped, and so is
  the retry state of automatic certificates for names no longer configured:
  they piled up over many edits.
- Console: the Basic auth page is now **Authentication**, with a section for
  OIDC providers: a card each with Test, Edit and Delete, and an Add
  provider wizard (Discover, a client secret or a certificate made here,
  options, then what to register with the provider).
- Console: the rule editor's serve rows offer the oidc items under *Who may
  use it*, with the requirements; the config tree lists the providers.

## v1.5.2

- The console shows the proxy's version next to its name, once signed in.
- Busy streams are batched: when a read comes back short in the middle of a
  stream, the direction waits 5 ms and moves what arrived meanwhile with it,
  for far fewer wake-ups and system calls per byte. Spliced, copied and
  terminated connections alike; a request waiting for its reply is not held.
  `low_latency: true` in `global` turns it off. `short_read_delay_us` is
  replaced by it and now ignored, with a log line.
- Console: rates (per connection, rule, listener and total) are measured
  over a rolling 5 seconds and smoothed, instead of 1.5 seconds. A slow
  connection (a write a second, or less) read 0, 667 or 1,290 b/s in turn
  before; it reads its real rate now, and a live stream is no longer read
  about 10% low between two polls.

## v1.5.1

- The console's domain is optional. Unset, or `-console_domain none`, the
  console is its listener's `$no_sni` rule: clients reaching it by IP
  address, with a certificate from a local CA for the address they
  connected to (the default cert is `local-ca` then; `auto` is an error).
  An IP address as the domain is the same rule, its certificate for that
  address only. `config.yaml` can't have a `$no_sni` rule on the console's
  listener then; the console accepts any IP address in Host (or that one),
  never a host name. Useful for a console on a listener of its own, by IP.

## v1.5.0

Breaking:
- The configuration is YAML: `config.yaml` (the default path) with
  `global`, `logging`, `listeners`, `routes` (each a `listener` and its
  `rules`) and `basic_auth`. Lists are YAML lists. A rule's `pattern` is now
  `domain`, `target_host` + `target_port` are one `target: host:port` (IPv6
  in brackets), and `proxy` + `proxy_version` are `proxy: v1 | v2`. There is
  no converter: see `config.yaml` and `samples/` for the new form. (A local
  CA's own settings file, `<ca_root>/caNNN/config.toml`, is unchanged.)
- The web console is no longer configured in the file, and is on by
  default: `-console_domain <name>` (or `$CONSOLE_DOMAIN`) and
  `$CONSOLE_PASSWORD` (the password, or a hash) are required, or the proxy
  refuses to start and says so; `-noconsole` turns it off. It listens on
  all addresses, port 443, with `cert: auto`; `-console_bind`,
  `-console_port` and `-console_cert` (or `$CONSOLE_BIND`, `$CONSOLE_PORT`,
  `$CONSOLE_CERT`) change that. It is always served over TLS, inside the
  proxy, on a listener it owns, named `$console` on any port. That listener's name, bind and port, and the rule for the console's
  domain, can't be changed from `config.yaml`, which may still list the
  listener with other options (`proxy_trust_source`, `max_connections`,
  timeouts, speed limits) and route more rules to it. Another listener with
  exactly its bind and port is an error. The console can't stop its own rule
  or listener. Without a console, nothing is reserved.
- One folder for all certificates: `cert_root` (default `./certs`) holds the
  CAs (`ca001`, `ca002`, ...) and `acme/` (the automatic certificates and the
  ACME account). `ca_root` is renamed `cert_root` and `cert_path` is gone,
  both load errors that say what to write. Certificates in an old
  `cert_path` aren't read: each name is issued again, or move them into
  `<cert_root>/acme`.
- `proxy_protocol_from` is renamed `proxy_trust_source`. The old name is a
  load error that shows what to write.
- New password hashes (`tlsproxy --hash-password`) are argon2id. Existing
  `pbkdf2-sha256$...` hashes keep working.

Renewal:
- The local CAs' renewal pass (at start, then every 6 hours) runs on its own,
  so automatic certificates aren't held up while it works, and has 5 hours:
  what it doesn't get to by then waits for the next pass or a client's
  handshake, so two passes never overlap.
- A pass that finds a CA unchanged keeps it as it is, so what the CA issued
  is not checked against it again at its next handshake.
- Tests for renewal: a local CA 14 days from expiry is renewed (one with
  years left is not); an issued certificate 14 days from expiry part way
  through a run is renewed by the pass or the next handshake and served at
  once (one with 45 of 90 days left is not); the pass stops at its time
  limit and the next one finishes the job; an ACME certificate from Pebble
  14 days from expiry is renewed by the worker and served (a fresh one is
  not).

New:
- Serving HTTP here: a rule with `serve` entries answers HTTP itself, inside
  the TLS connection it terminates, with no target and no second hop.
  `{type: reverse_proxy, prefix: /api/, target: "http://h:p"}` (or
  `https://`; `strip_prefix`, `force_host`, `tls_verify`) and
  `{type: static_content, prefix: /assets/, base_dir: /folder}` (the prefix
  stands for the folder; no listings, no hidden files except `.well-known`,
  no symlinks out of it). The longest prefix wins; none is 404. The target
  gets the client's own address in `X-Forwarded-For` / `X-Real-IP`,
  `X-Forwarded-Proto: https`, `X-Forwarded-Host`, `X-Forwarded-Port`,
  `X-Forwarded-Prefix` (with `strip_prefix`), `Forwarded` (RFC 7239),
  `X-Forwarded-By: tlsproxy_go_quick/<version>` and `Via`; what the client
  sent in those is replaced (`Via` is added to).
  Clients get HTTP/2 if they ask. Each request is routed by its Host with the
  running configuration (a reload applies to the next request; a Host
  another rule serves gets 421).
- `basic_auth`: users (`username` with `password_hash` (argon2id or
  pbkdf2-sha256) or `password_plain`) that a serve entry asks for with
  `basic_auth: <name>`. A matched password is remembered for 5 minutes.
- `static_content` serves a folder's `index.html`, else its `index.htm`,
  else, with `directory_listing: true`, a listing page (sortable,
  filterable, light or dark; hidden files left out), else `403`. A
  `base_dir` that is missing at load is tried again on request, so making
  it later needs no reload.
- What the proxy answers itself (the console, serve entries, the port-80
  redirect) says `Server: tlsproxy_go_quick`; a reverse_proxy response's
  `Server` header is replaced with it. The directory listing links to the
  project on GitHub.
- The config editor's *Save & apply* validates first, as *Validate* does:
  an invalid file is not saved and the result points at its line; a valid
  one is saved and its settings tree and warnings are shown under the
  outcome.
- The console lists each listener's rules in the order they are tried
  (`$no_sni`, exact names, wildcards from the most specific, `$anything_else`
  last), and a rule's serve entries as a request tries them: the longest
  prefix first, `/` last; the editor saves them in that order.
- The console's rule editor has *Serve it here*, one card per serve entry:
  the prefix and target (or folder), the Host header on a row of its own,
  *strip the prefix* and *verify the target's certificate* as checkboxes,
  who may use it (anyone, or the users of a basic_auth group), and an example
  of where a request goes. It saves through the
  YAML tree: comments elsewhere in the file are kept. A **Basic auth** page
  adds, renames (with the serve entries that use it) and deletes groups, and
  adds, deletes, disables and sets the password and expiry of users;
  passwords are hashed in the proxy and never sent back to the page.
- A `basic_auth` user can have `disabled: true` and `expires:` (a date,
  through the end of that day UTC, or an RFC 3339 time; default never).
- `cert: local-ca` serves clients without SNI (`domain: NONE`, or `ANY`):
  a certificate for the IP address they connected to, or with IP addresses
  in `cert_domains`, one certificate for all of them (a `NONE` rule may add
  host names). An IP address sent as SNI is routed as no SNI and refused
  unless `cert_domains` lists it (it used to be a bad ClientHello).
  `cert: auto` on `NONE` stays an error, now pointing at `local-ca`.
- The console's Certificates and CAs pages are one **Certificates** page
  with a sub-tab per issuer (ACME, then each CA): the issuer on top, the
  certificates it issued in a table below; *+ New CA* and *Import CA…* sit
  in the sub-tab bar. The address remembers the sub-tab (`#certs/ca002`).
- `$console` in `listeners` and `routes` is the console's listener,
  whatever its port, so moving the console needs no edit. No other listener
  can be named so, and without a console it is an error; `https` is an
  ordinary name.
- What no rule takes is denied as before; the console now shows that as a
  locked `$anything_else → deny (implicit)` rule on each listener without
  one, with the connections it refused.
- A listener whose exact addresses another takes over (a rename) keeps its
  socket open instead of reopening the port.
- Error messages no longer mention the removed `cert = <directory>`.

## v1.4.1

Breaking:
- Every port is an explicit `[[listener]]`: `[global] bind` and `port` are
  gone, and a file needs at least one `[[listener]]`. A config that still
  sets them is refused with an error showing what to write instead:

      [[listener]]
      name = https
      bind = 0.0.0.0
      port = 443

  Names in logs, the console and the flow log are now the listener's own
  (it was `default` for the implicit one).

- Every `[[host]]` needs `listener = <name>`, even with a single listener.
- Every allow rule needs `target_port`; it no longer defaults to 443.

  Both are load errors that name the rule's line. The console's rule form
  asks for both.

## v1.4.0

- `[global] remember_nonce = true` (the default): loop detection. A hash of
  every ClientHello passed through is kept for 10 s (a fixed lock-free table
  of 1M entries); a connection whose ClientHello comes back is this proxy's
  own and is refused, instead of looping until `max_connections` runs out
  (e.g. `ANY` → `${host}` with a name that points at this machine).

## v1.3.0

- `[global] http_to_https_redirect = true` (default false): a listener named
  `http-to-https-redirect` on port 80 answers every plain HTTP request with a
  redirect to the same URL on `https://` (301 for GET/HEAD, 308 otherwise),
  whatever the name; keep-alive supported, request bodies never read. It
  follows hot reload, is shown in the console with Stop/Start and its
  connections (not editable), and its connections are in the flow log. The
  name is reserved.

## v1.2.1

Breaking:
- `dns_resolvers` has no default any more: `cert = auto` with
  `public_ip_address` needs it, or the config is refused with an error that
  says what to add (e.g. `dns_resolvers = 1.1.1.1; 8.8.8.8; 2606:4700:4700::1111`).
  Entries must be IP addresses or IP:port.

- Console: certificates are cards, with a filter (name, CA, status) and a
  Remove button. A local CA's certificate can always be removed (archived;
  the next client gets a new one); an ACME one only when something is wrong
  with it (expired, last attempt failed, unusable files). The server enforces
  the same rule. Removed ACME certificates go to `<cert_path>/_archive`,
  deleted after 14 days.
- A local CA's certificate in memory is checked again (once) whenever its CA
  changes, and served with the CA's current chain; one the CA did not sign is
  archived and replaced. Serving still reads no file.
- DNS pre-check: at most three attempts, each the next resolver in turn and
  each given 3 seconds (not configurable); no answer at all is a no. Errors
  name the resolver actually asked (not the system one), stop at a definite
  "no such host", and list every attempt that failed.
- Releases also push the image to `ghcr.io/wushilin/tlsproxy_go_quick`
  (listed under the repository's Packages); v1.2.0 is copied there as is.
- Release binaries no longer include FreeBSD arm64 (build it with
  `GOOS=freebsd GOARCH=arm64 go build`).

## v1.2.0

Breaking:
- `cert = <dir>` is removed: terminate TLS with `cert = auto` (ACME) or
  `cert = local-ca` (import the CA that issued your certificate). A config
  that still names a directory fails to load and says so.
- Capture references are written in braces: `${1}`, `${2}`, `${host}` (or
  `${0}`). A bare `$1` fails to load, naming the fix.

New:
- Local CAs (`cert = local-ca[:caNNN]`, `ca_root`): generate or import CAs on
  the console's CAs page; one certificate per name, issued on first use and
  renewed in the background; per-CA `config.toml`; `cert_domains` globs.
- Several `[[listener]]` sections, each with its own rules and overrides,
  opened, moved and closed live; start and stop from the console.
- Speed limits per rule and per listener (`max_aggregated_speed`,
  `max_single_connection_speed`).
- Zero-copy splice(2) relaying for passed-through connections on Linux.
- Console under `/tlsproxy_quick/`: Listeners page with wizards, Flow log,
  CAs page, config validation tree and a config reference.
- `cert_validate_args`; listener names with spaces and punctuation.
- Docker image `docker.io/wushilin/tlsproxy_go_quick` (linux/amd64, arm64).

Improved:
- No locks shared between connections on the serving path; a mutex-profile
  test keeps it that way.
- TLS-ALPN-01 is answered only for rules that terminate TLS here.
- The test suite is self-contained (Pebble runs in-process, dependencies are
  vendored) and needs no network; combination tests cover every TLS mode,
  backend and PROXY protocol setting.

## v1.1.1

- Build release binaries for Windows, Linux and FreeBSD on amd64 and arm64;
  add native Windows CI tests alongside Linux and FreeBSD checks.
- Handle Windows directory syncing, Ctrl+C log flushing, admission executables
  and test binary filenames explicitly.
- Prevent stale password rewrites and logins surviving password changes.
- Cancel obsolete certificate jobs on reload and reject stale script decisions
  and certificate results; detect changes to all certificate files by content.
- Add optional Secure console cookies and safely handle revoked sessions.
- Count partial writes in traffic statistics, including the initial ClientHello.
- Add regression coverage for authentication, certificate updates and reloads.
