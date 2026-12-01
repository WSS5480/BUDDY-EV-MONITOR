# HANDOFF — Buddy EV Monitor (start here)

Buddy EV Monitor lets Claude check and control Steve's Tesla. It's a remote MCP server (a Claude
custom connector) on Tesla's official Fleet API, plus a small owner web page for setup.

Update this file **in the same commit as every change**: change log, decisions, open items.

## How Steve works (his rules)
- Terse, informal, often voice. Lead with the result; short, practical, with the reason.
- End every reply with the links: app, Render dashboard, GitHub repo.
- **Free plan only** for now (Render free web service + Render free Postgres). Nothing paid
  without his yes.
- He enters every secret himself in Render. Never ask for, read or type his Tesla client secret,
  tokens or passwords. Give exact env var names, each in its own copy box, no stray spaces.
- Three roles every session: coder, first reviewer, second reviewer. At the first sign of
  degradation the coder retires to first reviewer, the first reviewer moves to second reviewer and
  the second reviewer falls off. Independent reviewers check the code before anything ships;
  reviewers don't push code themselves (they report, the coder verifies and pushes).
- UI: wrap info (cards, no sideways tables), headers over their data, summary tiles drill down
  with a back button, phone first.
- Every car command runs on Steve's command with no approval tap (his decision 2026-11-16, see
  Decisions). The approval page was removed.
- Keep the Karaoke repo (WSS5480/Karaoke) and its Render service untouched. This app's code
  started there in Aug 2026 and was moved out with its history on Nov 15 2026.

## How it's built
- Python 3.13, `app/` package, run by uvicorn.
  - `app/main.py` — MCP server (`mcp` SDK 2.3, MCPServer) with the tools, OAuth for the connector,
    and the owner web routes (custom routes).
  - `app/auth.py` — OAuth provider for Claude (dynamic client registration, PKCE, single-use codes
    and rotating refresh tokens, stored hashed) and the owner password / web session.
  - `app/tesla.py` — Tesla sign-in tokens (refresh tokens are single use; always save the newest),
    the P-256 virtual key (created on first run, stored in the DB), partner registration, vehicle
    data and commands via `tesla-fleet-api` (signs commands itself when the car requires the
    Vehicle Command protocol, else plain REST; checked with fleet_status, cached a week).
  - `app/store.py` — key-value table `bem_kv` in Postgres (DATABASE_URL, Render Postgres since
    2026-12-01) or a SQLite file when no
    DATABASE_URL (local only; on Render free that's wiped on restart).
  - `app/pages.py` — owner pages (sign-in, setup checklist, car tiles that drill down,
    security buttons).
  - `app/crypt.py` — Fernet encryption (key from SECRET_KEY) for the Tesla tokens and car key.
- Tesla's library errors subclass **BaseException**, not Exception: catch `TeslaFleetError`.
- tesla-fleet-api 1.23.1 (pinned): the car list is `api.products()` (GET /api/1/products, filter
  entries with a `vin`). `api.vehicles` only has createFleet/createSigned; there is no
  `api.vehicles.list()`.

### Endpoints
- `/` owner page (password = OWNER_PASSWORD). `/auth/login` + `/auth/callback` Tesla sign-in.
- `/setup/register` (POST) one-time Tesla partner registration for this domain.
- `/.well-known/appspecific/com.tesla.3p.public-key.pem` public virtual key.
- `/mcp` the connector (Bearer token from our OAuth). `/authorize`, `/token`, `/register`,
  `/revoke`, `/.well-known/oauth-*` from the SDK. `/connect` owner password page during connect.
- `/setup/disconnect-claude`, `/setup/signout-all` (POST) owner kill switches.
- `/setup/clear-pause` (POST) owner lifts the sign-in pause and per-address lockouts.
- `/healthz` (`?db=1` also touches the database: used by the keep-alive).

### Tools
Read: list_vehicles, vehicle_status. Actions: wake_vehicle, lock_doors, climate_on/off,
set_temperature (F), start/stop_charging, set_charge_limit, honk_horn, flash_lights,
close_windows, unlock_doors, open_trunk, open_frunk, vent_windows, remote_start (the last five
are logged as "Open-the-car command" warnings). No tool needs an approval step.

## Settings (Render → Environment)
`TESLA_CLIENT_ID`, `TESLA_CLIENT_SECRET`, `OWNER_PASSWORD` (12+ chars; shorter = sign-in
refused), `DATABASE_URL` (Internal Database URL of buddy-ev-monitor-db; same Render region, so
no SSL settings needed), `SECRET_KEY` (Render Generate). If
SECRET_KEY changes, saved data can't be read: put the old one back, or use "Make a new car key"
on the owner page and then Register, sign in with Tesla and pair the car again. Optional: `TESLA_VIN` (pick a car), `TESLA_REGION` (na default), `APP_URL`
(defaults to Render's RENDER_EXTERNAL_URL).

Tesla developer app (developer.tesla.com) must have: allowed origin = app URL, redirect URI =
`<app URL>/auth/callback`, scopes incl. vehicle commands + charging commands + location, a
payment method and a billing limit above $0 (default $0 disables the app).

## Run / test / ship
- Local: `pip install -r requirements.txt` then
  `APP_URL=http://localhost:8765 OWNER_PASSWORD=testpass-long-1 TESLA_CLIENT_ID=x TESLA_CLIENT_SECRET=y SECRET_KEY=test TESLA_VIN=TESTVIN123 SQLITE_PATH=/tmp/bem.db uvicorn app.main:app --port 8765`
  and `python tests/smoke_flow.py` (connector OAuth, redirect allow-list, tools,
  no approval links, owner pages, headers, cross-site POSTs, VIN check, host check, disconnect,
  app-wide password cap and the owner clearing it; run it on a fresh DB). Add `DATABASE_URL=postgresql://...`
  to test the Postgres path. `python tests/fake_tesla.py` checks the Tesla side against a fake
  Fleet API (token refresh, wake, refusals, signed switch, window location, encryption, car list
  and VIN lookup with no TESLA_VIN). `python tests/test_library_api.py` checks every Tesla library
  call the app makes against the real installed tesla-fleet-api (method exists, arguments fit).
  Run all three before every push.
- Ship: push `main`; Render auto-deploys. Since 2026-12-01 the app lives in Render's **Karaoke**
  workspace (tea-dauur2p7lnhs73a29utg), Ohio, free plan: web service buddy-ev-monitor
  (srv-dc7ghd0n74is73cam9qg, https://buddy-ev-monitor-rcpz.onrender.com) and free Postgres
  buddy-ev-monitor-db (dpg-dc7gfl2fngtc738p0u40-a). PYTHON_VERSION=3.13.0 set on the service. MY APPS is at the hobby 25-service
  limit, so nothing new fits there. The Karaoke app in that workspace is not touched.
  Created via the Render API, so render.yaml isn't applied (health check path and SECRET_KEY
  generate are set by hand in the dashboard). The first service (srv-dbsvma7f3r2c73bh1q8g,
  buddy-ev-monitor-gk37.onrender.com, MY APPS) was deleted from Render by 2026-12-01.

## Free-plan limits
- Sleeps after 15 min idle; first request takes about a minute (Claude may need a retry).
  Claude's "Add custom connector" check fails if the service is asleep: open the app URL, wait
  for it to load, then add the connector again.
- No background jobs (no alerts). Render's free Postgres **expires 30 days after creation**:
  buddy-ev-monitor-db expires **2026-12-31**, then Render gives a short grace period to upgrade
  (~$6/mo basic) before deleting it. When it goes, the Tesla sign-in and car key go with it (sign
  in to Tesla and pair the car again on a new database). Render allows one free Postgres per
  workspace. Tesla refresh tokens also lapse after ~3 months unused.

## Decisions
- 2026-11-15 — Rebuilt in Python, not the old Node: `tesla-fleet-api` signs vehicle commands
  natively (no Go proxy). Reason: unlock/climate/charging need signed commands on newer cars.
- 2026-11-15 — Own repo BUDDY-EV-MONITOR, history copied from Karaoke (commits b07da3a..83ff43a).
  Reason: Steve asked to move it out without touching karaoke.
- 2026-11-15 — Free Render + free Supabase for storage. Reason: Steve wants the free plan;
  Render free has no disk and Tesla refresh tokens rotate, so they must live in a database.
- 2026-11-15 — Connector protected by our own OAuth + owner password. Reason: only Steve may use
  it; Claude custom connectors support OAuth with dynamic registration.
- 2026-11-15 — Unlock/trunk/frunk/vent/remote start need the owner to tap Approve on the app's
  own page (signed in), not a code Claude repeats back. Reason: Steve's confirmation rule; a code
  in the chat could be replayed by Claude itself if a web page or email tricked it.
- 2026-11-16 — Unlock, trunk and frunk no longer need the approval tap; they run when Steve asks
  Claude. Reason: Steve's own request ("You have my authority to do on my command, open my car."),
  after being told anyone who gets into his Claude account could then open the car; he answered
  "Not worried." Kept: owner password on the connector (OAuth), a log line for every open command,
  tool text telling Claude to act only on the owner's own request, and the approval tap for vent
  windows and remote start (he didn't name those). To bring the tap back, restore the `_approval`
  call in those three tools (see git history before this change).
- 2026-11-16 (later) — Every car command runs with no approval tap, vent_windows and remote_start
  included; the approval code and /approve page were removed. Reason: Steve's own request ("All
  commands for my car no longer need tap."), having already accepted that anyone who gets into
  his Claude account could then open or start the car. Kept: owner password on the connector, a
  log line for each open/start command, and tool text telling Claude to act only on the owner's
  own request. To bring approvals back, restore `_approval` and the /approve route from commit
  1f8c2b7.
- 2026-11-15 — Table `bem_kv` gets RLS on and no grants for Supabase's anon/authenticated roles,
  and Tesla tokens + car key are Fernet-encrypted with SECRET_KEY. Reason: second review found
  Supabase's REST API would otherwise expose the table to anyone with the anon key.
- 2026-11-15 — Connector redirect allow-list (claude.ai / claude.com callbacks only), 25-client
  cap, per-address password lockout plus one wrong guess per second overall (the forwarded
  address can be faked), fixed notice codes, security headers, stateless MCP transport (Render
  free sleeps). Reason: first and second reviews.
- 2026-11-15 — Car status on the web page loads only when he taps "Check car". Reason: each
  read costs Tesla API money; don't wake or poll on page load.

- 2026-12-01 — Storage moved from Supabase to a free Render Postgres in the Karaoke workspace,
  and the web service rebuilt there. Reason: Steve asked to move the database to Render and chose
  the free plan; the Supabase project was paused for a free-plan slot, and the first Render
  service had been deleted. MY APPS was full (25-service hobby limit), so Karaoke workspace.
  Old data not copied: the Tesla tokens and car key were encrypted with the deleted service's
  SECRET_KEY, and the connector logins were tied to the old address, so a fresh setup is needed.

## Change log
- 2026-11-15 — Moved Tesla monitor code out of Karaoke with history; rewrote as Python MCP
  connector with OAuth, signed commands, Postgres storage, owner setup page, smoke tests.

- 2026-11-15 — Security pass after two independent reviews (see Decisions): owner approvals,
  RLS + encryption, redirect allow-list, lockout, headers, kill switches, token-rejected refresh,
  25 s wake, REST-refused switch to signed, window commands send location, key race fix.

- 2026-11-15 — Third review (of the security pass): fixed owner lock-out by slow parallel
  guesses (delay now per request, not global), short passwords refused, client address from
  CF-Connecting-IP / last X-Forwarded-For, cross-site POST guard on every owner form, Tesla
  errors from the wake step no longer escape, "Make a new car key" recovery, VIN format check,
  "already used" message, Tesla outage vs expired sign-in, HSTS + no-store, plaintext key
  re-encrypted once SECRET_KEY is set. Live on Render at buddy-ev-monitor-gk37.

- 2026-11-15 — Fourth review: app-wide cap of 50 wrong owner passwords per hour (then new
  sign-ins pause; existing sessions and Claude keep working), client address must be a real IP,
  IPv6 grouped by /64, failed sign-ins logged with which header gave the address, cross-site
  check trusts Sec-Fetch-Site and otherwise compares Origin with Host, register errors caught.

- 2026-11-15 — Final review of the password cap: signed-in owner can reconnect Claude without a
  password and has a "Clear sign-in pause" button (so a guesser can't keep him out), right
  password during a pause says "paused" not "wrong", X-Forwarded-For uses the last entry (Render
  appends the real address), IPv4-mapped IPv6 counts as the IPv4 address.
- 2026-11-15 — Steve chose Supabase: free project buddy-ev-monitor (ref mpnvxhpcxzdpxvuhobuw,
  us-east-2) created by the main chat. The app creates its own table `bem_kv` (with RLS and
  revokes) on startup, so nothing has to be created in Supabase by hand.

- 2026-11-15 — Live bug after Steve's first Tesla sign-in: home page 503 with AttributeError
  ('Vehicles' object has no attribute 'list'). The car list now uses `api.products()`; the home
  page shows a note instead of failing if the car check errors; approvals catch Tesla errors from
  the VIN lookup; new tests/test_library_api.py and fake-Tesla checks would have caught it
  (tests had always set TESLA_VIN, which skipped the car list).
- 2026-11-15 — Review of that hotfix (no blockers): /api/status ("Check car") and the Tesla
  sign-in callback now turn network/database errors into a message instead of a 500; the public
  key route too; the home page's "Couldn't check the car" note now actually shows on unexpected
  errors; fake-Tesla pairing check asserts True.

- 2026-11-15 — Live: Steve registered, signed in with Tesla, paired the car and added the
  connector in Claude (second try, after a cold start). vehicle_status from Claude returned real
  data (online, 96%, locked). No commands tested on the car yet.
- 2026-11-16 — unlock_doors, open_trunk and open_frunk run on Steve's command with no approval
  link (logged); vent_windows and remote_start keep the approval tap; connector instructions to
  Claude updated to match; smoke test updated.
- 2026-11-16 — vent_windows and remote_start no longer need approval either; approval code and
  the /approve page removed; connector instructions and smoke test updated.
  Independent review passed with no blockers; two stale "approval" comments tidied after it.

- 2026-12-01 — Moved to Render Postgres (free, Karaoke workspace, expires 2026-12-31) and a new
  free web service; store.py notes and the "can't reach the database" message no longer assume
  Supabase; README setup says to use the Internal Database URL.

## Recovery
- Locked out of sign-in on a new device with no signed-in device left: connect to
  buddy-ev-monitor-db (Render page → Connect → PSQL command) and run
  `DELETE FROM bem_kv WHERE k LIKE 'web:fails%';` then sign in.

## Open items
- Confirm on Render which header carries the real client address: look for "Wrong owner
  password ... (via cf-connecting-ip)" in the logs after one wrong try.
- After "Make a new car key", Tesla may still list the car as paired until it's paired again.
- Signed vehicle sessions are made per command (an extra handshake each time). Caching one per
  VIN would be faster; not done yet.
- Two instances overlapping during a deploy each have their own refresh lock; Tesla's 24 h grace
  on the old refresh token covers the rare clash.
- Render settings filled by Steve; DATABASE_URL = Render Internal Database URL.
- New address means Steve redoes setup: Tesla developer app allowed origin + redirect URI
  (`https://buddy-ev-monitor-rcpz.onrender.com/auth/callback`), Register, Sign in with Tesla,
  Add key to car, and re-add the Claude connector at `/mcp`. Pending as of 2026-12-01.
- Free database expires 2026-12-31: decide before then (upgrade ~$6/mo, or new free DB + re-pair).
- Old Supabase project buddy-ev-monitor (paused since 2026-11-17) is no longer used; Steve decides
  whether to delete it. Its data can't be read without the old SECRET_KEY anyway.
- Old Tesla public key in Karaoke history is unused now (the app makes a new key).
- Read works on the real car. Commands not yet tested on the car (don't test unlock/open without
  Steve asking).
