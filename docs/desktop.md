# Desktop app

This page covers `apps/desktop`, the native console for Cite nodes: how to get it, how it stores nodes and tokens, and how it differs from the web dashboard.

## What it is

The desktop app is a client for the connector API. Its views are Overview, Nodes, Sites (with a site page and a create form), Topology, DNS, Databases, Traffic, Analytics, Firewall, Maintenance and Settings. The web console has no Analytics or DNS view, and the app has no Redirects table. The app talks to each connector directly over HTTPS. It does not need the dashboard container, and the dashboard does not need it. The DNS view also talks directly to the DNS providers you connect, and never through a node.

The app uses a neutral ink palette with one accent colour and pill-shaped buttons, and its text is sentence case. It is dark only for now and does not follow the OS light or dark setting.

It is built with GPUI and lives in its own Cargo workspace, outside the root `Cargo.toml`, so `cargo build` at the repository root does not build it.

## Getting it

Every run of the `apps` workflow uploads desktop builds as artifacts, and each `v*` tag attaches them to the GitHub release together with a `.sha256` file:

| Platform | Archive |
|---|---|
| macOS, Apple silicon and Intel | `Cite-<version>-macos-<arch>.zip` containing `Cite.app` (macOS 13 or newer) |
| Linux x64 | `cite-desktop-<version>-linux-<arch>.tar.gz` with the binary, `cite.desktop` and a short README |
| Windows x64 | `cite-desktop-<version>-windows-x86_64.zip` with `cite-desktop.exe` |

The builds are unsigned and not notarised. On macOS, Gatekeeper blocks the first launch: right-click `Cite.app` and choose Open. On Windows, SmartScreen warns about an unknown publisher: choose More info, then Run anyway. The Windows build is marked experimental in CI. On Linux, put `cite-desktop` on your `PATH` and copy `cite.desktop` to `~/.local/share/applications/`.

To build from source you need Rust 1.100 or newer:

```bash
cd apps/desktop
cargo build --release --locked
./target/release/cite-desktop
```

On Linux the build needs the development packages CI installs: `libxkbcommon-x11-dev`, `libxkbcommon-dev`, `libwayland-dev`, `libxcb1-dev`, `libfontconfig-dev`, `libasound2-dev`, `libssl-dev`, `libvulkan-dev`, `libdbus-1-dev`, `mesa-vulkan-drivers`, `pkg-config`, `cmake` and `clang`.

## Command line

```
cite-desktop [--demo] [--view <name>] [--node <name>]
```

| Flag | Effect |
|---|---|
| `--demo` | Runs against built-in sample data instead of real nodes, for trying the app. |
| `--view <name>` | Opens on a view: `overview`, `nodes`, `sites`, `site-detail`, `site-new`, `topology`, `dns`, `dns-records`, `dns-sync`, `dns-providers`, `databases`, `traffic`, `request-detail`, `analytics`, `bots`, `explore`, `export`, `firewall`, `maintenance` or `settings`. The four `dns` names open the Zones, Records, Sync with sites and Providers tabs of the DNS view. The default is `overview`. |
| `--node <name>` | Selects a node on start. |
| `-h`, `--help` | Prints the usage and exits. |

## Choosing nodes

The node switcher picks one node or All nodes. It sets which nodes a page reads. It never chooses where a write goes.

| Screen | Reads | Writes |
|---|---|---|
| Sites, Firewall | Every node in the switcher scope | Firewall uses the node picker. |
| Maintenance, Topology | Every node | Maintenance uses per-node switches, confirmed bulk actions and the node picker for Delete page. |
| DNS | Does not follow the switcher. Zones and records come from the connected DNS providers, and Sync with sites reads the sites of every configured node | The DNS providers, never a node. |
| Site page | The node it was opened on | That node. Saving the form asks which nodes when several hold the site. |
| Settings (tabs that need a node), Traffic Explore and Export, Analytics export | One node, chosen on a node bar | That node. |

The node picker opens before a firewall change, a page delete and a save on a site that several nodes hold.

- Under All nodes nothing is ticked. With one node selected in the switcher, that node is ticked.
- Offline nodes are listed but cannot be ticked.
- The confirm button names the target, for example "Apply for edge-nyc", and stays disabled until a node is ticked.
- One toast reports each node.

A node bar has one button per node, and an offline node cannot be picked. Under All nodes the screen shows "Choose a node to continue" and loads nothing until a node is picked. The bar appears only with two or more nodes. With one node there is nothing to choose, and that node is used. Moving the switcher drops a pick made under another switcher value.

## Sites and Topology

Sites has one row per site across nodes, with a status chip per node, a load sparkline and rate, and one state pill (Serving, Maintenance, Deploy failed or Needs attention). A scope control offers All nodes, one button per node and Needs attention. The rate comes from one facets call per node over 15 minutes.

Topology shows entries (host plus path prefix or regex), nodes and sites with requests per second on each link, drawn as line width.

- The busiest path is highlighted. Links with no traffic now are dashed.
- An offline node stays on the chart.
- Click a node to dim the routes that do not pass through it. Click it again to clear.
- A single-endpoint Rust API appears as a site with its path regex.
- It refreshes about every 10 seconds while the view is on screen in an active window.

## Maintenance

Maintenance has one page library across nodes and a site by node matrix.

- Pages are stored per node and compared across nodes. A card per page shows a chip for each node that holds it and a `differs` pill when copies differ.
- Bring nodes in line lists the changes per node, then on confirmation creates missing pages and replaces differing copies with the version most nodes hold. Nothing is written when the page loads.
- Saving a page that reaches several nodes, or replaces a differing copy, lists the per-node changes first.
- A node that is offline or unreadable is never treated as missing a page.
- The matrix has one switch per site and node, plus Drain and Restore per node, each after confirmation.
- A node cannot serve a page it does not hold, so turning maintenance on creates the page on that node first.
- Delete page opens the node picker, limited to nodes that hold the page.

## Analytics page

Analytics in the sidebar is a filtered view of traffic, separate from the Traffic page. The filter bar picks the node (or all nodes, queried at the same time and merged), a time range (15m, 1h, 24h, 7d, 30d or a custom UTC range such as `2026-11-01 08:30`), sites, methods, status classes, bot classes, blocked or not, and text fields for host, path prefix, exact path, client IP or network (`10.0.0.0/8`), user agent, referer, content type, exact status and minimum duration. Every active filter is shown as a chip with a remove button. Nodes without the `analytics-filters` capability understand only a window and one site; the page then hides the other controls and says which nodes were limited.

The page shows headline tiles with the change against the previous equal-length period (a rise in errors or latency is red), requests, errors and blocked over time, bandwidth, status classes, methods, latency percentiles, top paths, hosts, referers, user agents, client IPs and statuses (click a row to filter by it), bot share and classes (click a class to filter), and a request log that loads fifty at a time per node with "Load more" and a detail panel. A "Partial result" banner appears when the node read only the newest part of a large range. Auto refresh runs every ten seconds while the page and the window are active and never overlaps a running load.

Saved filters are stored in the app's config file as a name and a plain `key=value&key=value` text; nothing secret is in them. Copy puts the text on the clipboard so a colleague can paste it under "Use pasted filter". Export saves CSV or NDJSON of requests or hourly totals to the Downloads folder through the existing export route, from the node chosen on the filter bar. Under All nodes the Export card shows "Choose a node to continue". That route takes one site, one method, one bot class, a status range and a plain client address, so the page lists any filter it cannot apply before you export. The node offers no country breakdown, so there is none.

## Bot analytics and export

Traffic has four tabs that share the window picker. Requests lists recent requests with a bot class badge and score, and Details opens the captured headers and the signals behind the verdict. Bots shows the bot share, the split by class (human, suspect, crawler, tool, bot), the score distribution, the top signals and the top bot agents. Detection reads the headers first and then the user agent, and the score is a heuristic, not proof. Explore has a top-value explorer for any field and a Storage card with the analytics database size and the oldest and newest record on each node. A node that predates these endpoints shows as "needs an update" instead of failing the page.

Export streams a file from the node (requests, hourly rollups, the bot summary or a top list) as CSV or NDJSON, for the current window or a custom UTC range, with optional site, status, bot class, score, host, path, client IP, method and row limit filters. The app has no native save dialog, so the file goes to the `Downloads` folder under your home directory, named by the node, and an existing file is never replaced: a number is added to the name instead. The Explore and Export tabs read and write one node, chosen on a node bar. Until a node is chosen they show "Choose a node to continue".

## Retention, backups and archives

Analytics history is kept forever by default. Settings has a "Keep data" choice: Forever, or "Delete data older than N days" with a limit from 1 to 3650. "Archive old data before deleting it" is on by default, and choosing a limit with archiving off shows a warning that the deleted data cannot be recovered.

The Explore tab has a Backups and archives card for the node chosen on its node bar. Back up now writes a copy of the analytics database on the node. Cut old data removes everything older than a number of days or a UTC date: Preview shows how many rows would go and the oldest date, and Cut stays disabled until a preview of exactly those settings has succeeded. With archiving on, the rows are written to an archive file before they are deleted. With it off, Cut also needs the "I understand this deletes data permanently" box and a confirmation dialog.

The list shows each file's name, kind, size, creation time, short SHA-256 and row count. Download saves the file into the `Downloads` folder, never replacing an existing file, with an extension chosen by the app from the file kind (`.db` for backups, `.ndjson.gz` or `.csv.gz` for archives) rather than taken from the node. Restore and Delete ask for confirmation first. A node that predates these endpoints shows as "needs an update".

## Creating a site

Create site is a step-by-step wizard with a step indicator, Back and Next. Next stays disabled, with the reason beside it, until the visible step is valid. The first step asks where the site comes from, with two cards: "Build from a GitHub repository" (the default) and "Serve servers I already run". Only the fields of the chosen card appear afterwards.

- Repository (GitHub): the repository, branch, runtime, Node version and poll interval, which are every field the node's source accepts.
  - The repository takes owner/name or a pasted address: `https://github.com/owner/name`, with or without `.git`, a trailing slash, `www.`, a port, a query or fragment, `git@github.com:owner/name.git`, `ssh://git@github.com/owner/name.git`, or a `/tree/<branch>` link (a button then offers that branch). It is shortened to owner/name for the node. Other schemes, credentials in the address, percent-encoded or non-ASCII characters, `..` segments and pages inside a repository (issues, blob, pull) are refused with a specific message. An address on a host other than github.com is accepted with the note "The node fetches from its configured GitHub API (github.com unless CITE_GITHUB_API_URL is set). Other git hosts are not supported yet."
  - The branch follows the node's git ref rules (up to 100 characters, no leading `-`, no `..`).
  - Runtime lists every value the node accepts with one line each: `node` (install, build and run a Node.js site, server-rendered or static), `bun` (built like a Node.js site, then run by Bun), `static` (serve the built files only) and `rust` (build and run a Rust crate).
  - The Node version (22 or 24) is shown for every runtime except `rust`, because the node builds with it even when Bun or the static server runs the site.
  - The poll interval is `off` or at least `1m` (for example `5m`, `1h`, `1d`); anything shorter is refused here as the node refuses it.
  - The node has no package manager, install command, build command, output directory or start command in a site's source. A note under the fields says that the node detects the package manager from your lockfile (npm, pnpm, yarn or bun) and the build from `package.json` scripts; to override them the node itself needs its `CITE_PACKAGE_MANAGER`, `CITE_INSTALL_COMMAND`, `CITE_BUILD_COMMAND`, `CITE_OUTPUT_DIR`, `CITE_RENDERING`, `CITE_FRAMEWORK` or `CITE_START_COMMAND` settings, which the app cannot set.
  - The site is sent with both slots empty and a source; the node builds the live slot itself. The GitHub token control depends on the chosen nodes: if every chosen node already has a token (`CITE_GITHUB_TOKEN`), the field is hidden behind "Use a different token for this site"; if none or only some has one, the field is shown and required, and the final step refuses to continue without it. A hidden field never sends a token. In demo mode the first node has a token and the second does not.
- Servers: blue and green targets with weights and the health check (path, interval, timeout, rise and fall). These fields, and the wording "at least one blue target", exist only on this path; a GitHub site never asks for upstreams.
- Domains: name, kind, id, hosts and the optional routing paths: as many path prefixes and path regexes as needed (a request is routed when it starts with any prefix or matches any regex), each checked with the node's rules, with a sample path to test. The site page edits the same lists in its General card.
- Protection: the Access card described below.
- Place and review: the nodes, and a summary of every choice made.

## Certificates and Access

Settings has a Certificates card for the node chosen on the Settings node bar. It lists each certificate with its subject, issuer, validity dates, key type, short SHA-256 fingerprint, the number of names it carries and the site hosts it covers. The days left show as a chip: muted above 30 days, yellow under 30, red under 7 and once expired. A note lists site hosts that no certificate covers, other than sites set to Flexible, which need none. When the node has no HTTPS port, the card says so and offers an inline port field with Enable HTTPS; until a port is set the node stores certificates but serves nothing over TLS. If the node reports its certificate directory as not ready, Upload is turned off.

Upload and Replace share one panel with a name and either pasted PEM text or the paths of two files, one for the certificate chain and one for the private key. The certificate and key together are capped at 100 KiB, files must be regular files, names use letters, digits, spaces, dots, dashes and underscores and start with a letter or a digit, and the app checks the PEM markers before sending: a swapped pair, an encrypted key or a cut-off block is refused with a message. Files are read on a background task. The private key is hidden while you paste it, sent once in the request, never written to the config file or logged, and cleared from its input as soon as the request is sent, and from every input when the upload succeeds, the panel closes, you switch between pasting and files, you choose another node or you leave Settings. A panel opened for one node refuses to send anything if another node is chosen when you submit. The app zeroes the copies it makes of the key itself: the form copy, the file read buffer (also when the read fails or the file is not text), the text before and after line-ending normalisation, the upload plan and the request when it is dropped. It does not zero what it cannot reach: the text typed or pasted into the input box (emptying the box frees that text without overwriting it), the clipboard, the HTTP client's internal buffers and the allocator's freed memory. Errors from the node are shown as received. Replace asks for the key again. Delete asks for confirmation and names the hosts that would lose coverage. Certificates a person placed directly in the node's certificate directory are listed with the note "Placed by hand on the node: read-only"; the node refuses to change them through the API, so Replace and Delete are not offered for them. Any warning the node reports for a certificate appears under it. A node that predates certificate management shows as "needs an update".

The Cloudflare ranges card shows whether the node uses its built-in list or a custom one, the date of that list and the ranges themselves in an editor with one CIDR range per line. Save ranges checks every line before sending (bare addresses are accepted; a prefix of `/0` is refused because it would trust every address). Use built-in list clears the custom list.

On the Protection step of the create wizard and on the site page, an Access card has an "Only allow traffic through the Cloudflare proxy" checkbox and an HTTPS choice. The checkbox means requests that do not arrive from Cloudflare's network are refused; turn it on only for sites proxied by Cloudflare (orange cloud). It is not assumed for every site. The HTTPS choice is "Full (the node serves its own certificate)", which needs a certificate that covers the host, or "Flexible SSL (Cloudflare serves HTTPS to visitors and talks to your server over plain http)", which needs none on the node but leaves traffic between Cloudflare and your server unencrypted. Flexible SSL does not require the proxy option, but without it anyone can reach your server directly over plain http, and the form warns about that. The site page saves the whole site through the normal update, so a node that does not know these fields shows its own error instead of the change being hidden.

The Access card also has a Bots choice and the zone lock. Bots is Allow all, Block scrapers and tools, or Block all bots. Block all bots also refuses search engines, so the card warns about the SEO cost. Bots are recognised by their User-Agent header, which a scraper can fake, so this is not a security boundary, and blocked requests still show up in analytics. "Also require that requests come from MY Cloudflare account (advanced)" is available only while the proxy option is on and is optional: without it, anyone using Cloudflare could send traffic to your server address. With it, the node refuses requests that lack a secret header set once in a Cloudflare Transform Rule in your own account. The proxy option alone never mentions a Transform Rule, a secret or a header.

When the zone lock is switched on and saved (on the create form, for every node that took the site, or on the site page), the app asks the node for a fresh secret and shows it once in a panel with its header name (`X-Cite-Origin-Secret`), the Cloudflare steps (Rules, Transform Rules, Modify Request Header, Set static), a Copy button and a warning that it is not shown again. The panel disappears when you press "I have saved it" or leave the site page, and the app zeroes the copy it stored. That is all that is wiped: the text drawn on screen, the system clipboard after Copy, the node's response buffer and any copies made by the text renderer or the allocator are outside the app's control and are not overwritten. If the node reports that its secret store could not be read, the card says the lock state is unknown instead of claiming that no secret exists. Otherwise the card shows only whether a secret exists, when it was created and a short fingerprint. Rotate zone secret on the site page asks for confirmation first, because the old secret stops working at once and Cloudflare requests get a 403 until the Transform Rule has the new value. The copy button puts the secret on the system clipboard, which the app cannot clear for you.

## Editing a site

The site page shows the same form sections as the wizard, filled from the node: General (kind, name, hosts, routing paths; the id is shown but cannot change), Source (for sites built from GitHub: repository, branch, runtime, Node version, poll interval), Health check (path, interval, timeout, rise, fall) and Access. Each field is checked with the node's own rules as you type, and one Save writes the form. The stored GitHub token is never sent and never shown; the node keeps it. A "Unsaved changes" chip and Discard changes appear while the form differs from the node, and a reload (for example after a failed save) keeps your edits.

The node stores source settings on Save but only builds them on a deploy. When the repository, branch, runtime, Node version or poll interval changed, a second button, Save and redeploy, saves and then starts a deploy so the change takes effect; the line under the buttons says so. Routing, hosts, paths, health check and access apply as soon as they are saved. A source-built site is redeployed with its own "Redeploy from GitHub" card, which takes only a note; the client library always sends a target list, so the app sends a placeholder that the node ignores for source-built sites.

The node ignores the blue and green target lists in a site update (they only change through a deploy), so for a server site the targets are edited in the "Deploy new version" card, not in the form.

The same site id can exist on several nodes, and each node stores its own copy. The nodes that hold it are listed on the site page, and each links to its own page for the site.

- A site on one node saves to that node.
- A site on several nodes opens the node picker on Save, with this node ticked and no other. A node that holds a site with the same id but different hosts is named in the dialog.
- This node takes the whole edited form. Another node takes only name, kind, hosts, paths, health check and access on top of its own copy, so it keeps its own upstream targets, active slot, source, volumes and stored GitHub token.
- Save and redeploy redeploys on this node only. Deploy, switch, rollback and delete also stay on the node of the page.
- Maintenance has one switch per node that holds the site. Turn on everywhere and Turn off everywhere confirm first and cover only nodes that hold the same site.

## Volumes

The Volumes tab appears for a site the node runs as a server (not a static build) on a node with the `volumes` capability. It lists each volume with its mount path, size, state and creation time. Add and Remove edit the site's volume list, which Save writes. Delete removes the data the node keeps for a volume the site no longer lists, after confirmation. The app can list and delete volumes only. It cannot browse their files.

## Data and databases

The features are described in [Site data services](data.md). The app shows them for a node that lists the matching `data-*` capabilities, so a node without them keeps the pages it had. Passwords, external database URLs and S3 keys are write-only: nothing in the app shows one, and the masked inputs that take them are emptied after use.

**Data tab.** It sits between Volumes and Logs and appears for a site built from a repository, on a node that lists the data capabilities. Its cards cover Postgres (the mode choice with the trade-off table between dedicated and shared, resources, health, backup policy), databases and their users with the owner, read and write and read only levels and password rotation, environment links with the presets (Generic, Prisma, Drizzle, Auth.js, Better Auth), generated secrets, external Postgres, S3 attachments, and backups with their schedule and retention numbers, labels, pins, download, restore, push to S3 and prune preview. A change that starts a connector job shows the job's progress, and a banner says when a redeploy is needed.

**Databases view.** It sits between Topology and Traffic and lists the node's data status, the shared Postgres instance (enable, edit limits, restart, delete) with its tenants, whole-instance backups, S3 backup targets (add, edit, test, delete) and data left behind by deleted sites (purge).

**Conversion and moves.** The Data tab has a Convert card for switching a site between dedicated and shared on its node (with a freeze choice, then Cut over or Abort) and a "Move to another node" card for the staged transfer described in [Site data services](data.md#moving-a-database-to-another-node). A move needs a second node in the app. The form takes the database, the target node, how the site behaves during the final copy, and whether to replace a database of the same name on the target, replace manual variables of the same name, and cut over by itself when every row count matches. The app drives the transfer itself and keeps its state in `transfers.json` beside `desktop.json` (mode 0600, no secrets), writing it after every phase, so a move survives a restart of the app and can be resumed. A row shows the phase and offers Cancel, Resume, Cut over (refused while row counts differ) and Roll back. The Databases view has a Transfers card with the same rows.

## Status, logs and build settings (nodes 0.4.0 and newer)

A node lists what it can do in `GET /node` (`capabilities`), and the site page shows a card only when the node has the matching capability, so older nodes keep the pages they had. For a source-built site:

- Status (`site-status`): the phase (fetching, building, packing, promoting, idle, failed, unhealthy), a red box with the reason and a Copy button, a "Pending changes" chip when saved settings are not in the running build, a Redeploy button, and a table with one row per slot (container, health, restarts, exit code or out of memory, manager phase, live and head commit, HAProxy state). While a build runs the card refreshes every three seconds.
- Build settings (`source-build`): root directory, package manager, install and build commands, output directory, rendering (static or ssr), framework, start command, single-page fallback, prune, and the resource limits (serving and build memory in MiB and CPUs; the node defaults are 2 GiB and 2 CPUs for serving and 4 GiB and 2 CPUs for builds). A blank field means "let the node decide", and the hint reads "Auto (detected: X)" when a manager has detected a value. With `forges` the node's forge host is shown read-only. Saving a change the running build does not have asks "This change needs a rebuild" with Redeploy now or Later; resource changes apply on the next redeploy.
- GitHub token (`site-github-token`): where the token comes from (site, node or none), whether the node has one, verification and expiry, Set or Change token (write-only, wiped after sending) and Use the node token.
- Build and runtime environment (`site-build-env`, `site-runtime-env`): the variable names, Remove, and a Name and "Value (write-only)" form. No route returns a value, so the lists show names only. A value is wiped from the form after sending.
- Builds (`site-status`, `deploy-async`): the last build each manager reports (commit, result, reason) and a "Deploy this commit" box that starts a build of a branch, tag or commit without waiting.
- Logs (`site-logs`): manager or executor, blue or green, Follow (polls every two seconds with the node's cursor, only while the site page is on screen and the window is active), search, Copy, colour by level, ANSI codes removed, newest first, the last 5000 lines kept.
- Bot policy: under the Access card, "No bot blocking is active for this site" appears when the policy is Allow and no enabled firewall rule matches user agents; otherwise the rules that could block bots are listed.

The Sites list reads health with one HAProxy stats call per node and shows rows first, and the loaders of the overview, traffic and site pages run their independent requests together.

## Failed deploys and unhealthy sites

When the newest deployment entry is a failure, or the active slot has a target that is down, a red banner at the top of the site page shows: the newest failure's time, slot and the node's note in full with a Copy button; the state of each slot and each target as HAProxy reports it; a "What to check" list; and, for sites built from GitHub, the commands to read the logs on the node, each with a Copy button. The node has no log endpoint and reports only a status per target, not why a probe failed, so the banner says so and gives `docker logs --tail 200 cite-<site>-<slot>-manager` (clone, install and build output) and `docker logs --tail 200 cite-<site>-<slot>-executor` (the running site), with the names the node's orchestrator gives its containers. A later successful deploy clears the banner. Error toasts stay on screen until you click them away or start the next action, and failed saves and deploys show the node's message in full on the page.

Actions that finish after you have moved to another node, site or page never change the page you are on: the result appears as a toast that names where it happened, for example "Deploy on shop (edge-fra): ...". A zone secret or a new API token that arrives that way is kept under its own node (and site) and shown only on that page, so the site page of another node never displays it; a notice points to it, and a site page lists the other nodes that still hold a new secret for the same site.

## Firewall rules

Add rule has three kinds. Block keeps the Deny, Drop silently and Tarpit actions. Redirect sends matching requests to a target, either an absolute http or https URL or a path starting with `/`, with the placeholders `{scheme}`, `{host}`, `{www_host}`, `{apex_host}`, `{path}` and `{query}` and a status of 301, 302, 307 or 308; example buttons fill in common targets. Headers and CORS lets matching requests through while setting, adding or removing request or response headers (up to 16 changes, proxy-managed and identity headers are refused by the node) and optionally answering CORS with up to 32 origins, methods and headers, a max age up to 86400 seconds and credentials. The form refuses the origin `*` together with credentials before anything is sent, and the connector's own validation runs on the finished rule, so what the form accepts is what the node accepts.

Each matcher takes several values: values of one matcher are alternatives (any one may match) and different matchers must all match, as the node evaluates them. Path prefixes, methods, hosts and CIDR ranges are separated by commas or spaces; regexes (path, user agent, referer) are separated by spaces only, because a comma is valid inside a regex. Every value is checked with the node's own rules (at most 16 values per matcher, 256 characters each, the regex subset in the firewall guide). Besides the path, method, user agent, CIDR and host matchers there are a header matcher (a name compared by equality or by regex, optionally negated), a scheme matcher (HTTP or HTTPS) and a referer regex. A header value can be marked secret: it is hidden while you type, sent to the node, and never shown in the rule list, which prints `(hidden)` instead, or kept in the form after saving. A rule can be limited to one site by its id and given a label that appears in logs. The list shows each rule's effect (the action, `Redirect 301`, `Headers`, `CORS`), the redirect target or header and CORS summary, and the label. The presets come from the node and include Redirect to www, Redirect to the bare domain and Force HTTPS. A preset has no site, so for a redirect that should affect one site use Add rule with a site id instead.

### Rules across nodes

- The page reads rules from every node in the switcher scope. A node that cannot be read is named in a notice and left out.
- Identical rules (same id and same content, ignoring on or off) become one row with a chip per holder. A rule with the same id but different content on another node is a separate row with a `differs` pill.
- Hits over 24 hours are summed over the nodes that hold the row.
- The switch is on only when every holder has the rule on. A rule held by one node changes that node. A rule held by several opens the node picker, limited to its holders.
- Add rule, Save rule, Delete rule and Apply on a preset open the node picker. Saving a rule keeps each node's own on or off state.
- Matchers wrap onto as many lines as they need. One wider than its column ends in an ellipsis and shows in full on hover.
- The "N rules" pill on a preset lists, on hover, every rule the preset adds with its action and patterns.

## DNS

DNS sits in the sidebar between Topology and Databases. It manages the records of your domains at Cloudflare, Hetzner, DigitalOcean and Porkbun from the client, and can propose the records that point each site host at the node that serves it. The page has four tabs: Zones, Records, Sync with sites and Providers. The web dashboard has no DNS page.

### Providers and setup

Open Providers, pick a provider, press the button that opens its token page, create the credential there and paste it into the form. Connect verifies the credential with the provider first, and only a credential the provider accepts is stored. The Name field is how the account is listed, and two providers cannot have the same name.

- Cloudflare has a one-click setup. "Create token in Cloudflare" opens the Cloudflare create-token page with Zone: Read and DNS: Edit for all zones already ticked. Continue to the summary, create the token and paste it.
- Hetzner uses the Hetzner Cloud DNS API. Create a project API token with Read and Write in the Hetzner Console. Tokens from the retired DNS Console do not work.
- DigitalOcean takes a personal access token with a custom scope: domain read, create, update and delete.
- Porkbun takes an API key and a secret key, entered in two fields. API access must also be switched on for each domain at Porkbun, and Connect warns about domains where it is off.

The buttons for Hetzner, DigitalOcean and Porkbun open the provider's token page without any pre-filled scopes. Check verifies a connected provider's credential again, and Remove deletes the provider from the app after confirmation. Removing a provider deletes its keychain entry and changes nothing at the provider: its zones and records stay as they are.

The Providers tab also holds the inputs sync needs:

- **Where your nodes are.** Each node gets a public address: an IPv4 and/or an IPv6 address, or one CNAME target, not both. The form is pre-filled from the node's connector URL only when that URL holds a public IP address, and nothing is saved until Save is pressed. Saving an empty address clears the node's entry.
- **Defaults for new records.** The proxy default is Follow the site, Always proxy or Never proxy, and takes effect when you pick it. The default TTL is `auto` or 30 to 86400 seconds and is saved with its Save button. Both apply only to records the sync creates or updates.

### Zones

Zones lists every zone of every connected provider with its provider, status, plan, nameservers and, once loaded, its record count. Opening a zone goes to its records. A provider that cannot be read shows its reason and does not hide the zones of the others.

### Records

Pick a zone, then filter by text (name, value, comment, tag or type) and by type. You can add, edit and delete single records. Tick several records to delete them, turn the proxy on or off (Cloudflare), set one TTL or set one comment for all of them. Bulk delete, and clearing comments, ask for confirmation first. A record a bulk change cannot touch, such as a read-only type or a record that cannot be proxied, is skipped and counted in the result.

Records of type A, AAAA, CNAME, MX, TXT, NS, SRV and CAA can be created and changed. Other types in a zone are listed read-only and are never changed. MX and SRV have a separate Priority field, and an SRV value is written as `weight port target`. A TTL is `auto` or a number of seconds within the provider's range. A proxied record has an automatic TTL, and only A, AAAA and CNAME records can be proxied.

Every change is checked against what the provider can store before anything is sent, and one that fails the check is refused with the reason. After a change the zone is read again. Cloudflare applies changes in atomic batches of up to 200, so a batch either applies completely or not at all. The other providers apply changes one by one, so a partial failure is reported per record. Hetzner changes are asynchronous at the provider, and the app waits for each one to finish. A record that the provider owns, the provider's own apex NS records on Hetzner and DigitalOcean, is not listed.

| | Cloudflare | Hetzner | DigitalOcean | Porkbun |
|---|---|---|---|---|
| Credential | API token | Project API token | Personal access token | API key and secret key |
| Proxy | Yes, on A, AAAA and CNAME | No | No | No |
| Comments | Yes, 100 characters on Free zones and 500 on paid plans | Yes | No | Yes (Porkbun calls them notes) |
| Tags | Paid plans only, `name:value` | No | No | No |
| TTL | `auto`, or 60 to 86400 seconds | At least 60 seconds | At least 30 seconds | At least 600 seconds, and the account can set a higher minimum |
| `auto` TTL | Provider automatic TTL | Stored as the provider's default | Stored as the provider's default | Stored as the provider's default |
| Writes | Atomic batches of up to 200 | One by one, waiting for each to finish | One by one | One by one |

### Sync with sites

Sync reads the sites of every configured node, not only the node picked in the switcher. It compares each site hostname with the zones of all connected providers, where the longest matching zone name wins, and proposes the records that point each host at the node that serves it. A host served by several nodes gets one record per node. A node that cannot be read is named in a notice and its hosts are left out. A node without a public address on the Providers tab produces a No address item, and sync points you there when no node has one.

Each proposed item is one of:

| Item | Meaning | Ticked by default |
|---|---|---|
| Create | The zone has no record that points the host at the node. | Yes |
| Update | A matching record differs in content, TTL, proxy or comment. | Yes |
| Remove | A record the sync created earlier that no site needs any more, such as one for a host that no site serves. | No |
| Conflict | The change cannot be made as asked, for example a CNAME where an A record is needed, or a CNAME at a zone apex outside Cloudflare. | No |
| No zone | No connected zone covers the host. | No |
| No address | A node that serves the host has no usable public address. | No |
| Up to date | The records already match. | No |

Only items that carry a change can be ticked, and nothing changes until Apply. Apply first shows how many records will be created, updated and removed and which zones are touched, and a ticked change that fails the provider's checks stops it before anything is sent. Changes are sent per zone, and a failure in one zone does not stop the others. When it finishes, the page scans again and keeps the result of the apply visible, including every failure and any warning the provider returned.

The proxy default decides whether a proposed record is proxied. Follow the site proxies a record when the site only accepts Cloudflare traffic. It applies only on Cloudflare and only to A, AAAA and CNAME records, and a proxied record gets an automatic TTL. Where a provider has no automatic TTL, an `auto` default becomes 300 seconds, raised to the provider's minimum when that is higher.

Sync never removes a record it did not create. Records it creates carry the comment `Cite: <site> on <node>` on providers that keep comments, and only A, AAAA and CNAME records with that marker are ever proposed for removal. An update keeps a comment you wrote yourself. A provider without comments, such as DigitalOcean, never gets removals proposed. Clearing the comment of a record by hand, or in a bulk change, removes the marker, and sync then leaves that record alone.

### Network

Unlike the other pages, the DNS page does not go through a node. It talks to the providers over HTTPS at `api.cloudflare.com`, `api.hetzner.cloud`, `api.digitalocean.com` and `api.porkbun.com`, and trusts the bundled public roots. Redirects are not followed, replies are capped at 16 MiB, and a rate-limited request (429) is retried once when the wait is at most 10 seconds. A credential is sent only to its own provider. The provider enforces what a change may do, as the node does for the other pages.

### Demo mode

With `--demo` the page has two demo providers, Cloudflare and Hetzner, with sample zones. Edits last while the app runs, and adding a provider is disabled.

## Adding a node

Open Nodes and fill in a name, the connector URL and, when the node uses the CA from `init`, the CA certificate. The CA field takes either the PEM text or the path of a PEM file, for example the `cite-ca.pem` that `scripts/setup.sh` copies into its install directory. Compare the fingerprint printed by `init` before trusting it.

For credentials you can paste an API token, or switch to username login and enter the username, password and a TOTP code. With a login, the app signs in, creates an API token named `desktop-<hostname>`, signs the session out again and keeps only the token.

The URL must be a bare origin such as `https://edge.example.com:7443`, with no path, query or credentials. Plain `http://` is accepted only for loopback hosts. The node name is lowercase letters, digits and `-`, up to 40 characters.

## Where things are stored

| What | Where |
|---|---|
| Node list (name, URL, CA) | `~/Library/Application Support/Cite/desktop.json` on macOS. Elsewhere `$XDG_CONFIG_HOME/cite/desktop.json`, or `~/.config/cite/desktop.json` when that variable is unset or not absolute. Mode 0600. |
| Database transfers | `transfers.json` in the same directory. Mode 0600. Names, counts and phases only. |
| API tokens | The operating system keychain, under the service `dev.seggys116.cite`, with the node name as the account. |
| DNS provider credentials | The operating system keychain, under the service `dev.seggys116.cite.dns`, with the provider's generated id as the account. |
| DNS settings | The `dns` block of `desktop.json`: for each provider its id, kind and name, plus each node's public address, the proxy default and the default TTL. |

The config file never contains a token or a DNS credential, and the app refuses a config file with unknown fields. When a node is added the token goes to the keychain first, and the keychain entry is removed again if the config cannot be saved. Connecting a DNS provider works the same way: the credential is written to the keychain first, and removed again if the config cannot be saved.

Removing a node in the app removes it from the config and the keychain. It does not revoke the API token on the node. The connector only lets a login session revoke tokens (`DELETE /api/v1/tokens/{id}`), not an API token, so revoke it from a signed-in session such as the web dashboard's Settings page.

Removing a DNS provider removes it from the config and deletes its keychain entry. It changes nothing at the provider, and the credential stays valid there until you revoke it on the provider's site.

DNS credentials are local to the computer. The app does not sync the keychain between machines (iCloud keychain sync needs a signed app, and the builds are unsigned), so add the provider again on each computer.

## Behaviour worth knowing

The Traffic view refreshes every 3 seconds. The window opens at 1320 by 840 points. Cmd-Q quits.

The app enforces nothing the connector does not. Allowlists, TLS, token checks and validation all happen on the node, as described in the [security model](security-model.md). The exception is DNS: those changes go to the providers directly, and the providers enforce them. A desktop machine that holds tokens for several nodes and credentials for DNS providers is as sensitive as the dashboard server: anyone who can read its keychain can act on those nodes and change those zones.

See [Connector API](node-api.md) for the routes the app calls.
