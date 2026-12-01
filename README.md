# Sentinel

Security bot for your community: detects raids, spam and malicious links, and acts on them with rules you control.

- [Terms of Service](terms.html)
- [Privacy Policy](privacy.html)
- [Dashboard preview](dashboard.html)

## Repository audit and dashboard status

This repository currently contains only a static HTML landing page, Terms of Service, Privacy Policy, and a GitHub Pages workflow. There is no Discord bot source code, command or permission registry, database, API, server runtime, or test suite in this repository. The language statistic (HTML) matches the tracked application files.

Because of that, a real authenticated dashboard cannot yet be securely integrated here. In particular, static GitHub Pages cannot keep a Discord client secret or bot token private, verify guild permissions against Discord on the server, or persist server configuration into a bot/database. The dashboard page is an honest UI foundation: it labels bot-connected features as unavailable rather than showing fabricated stats or pretending changes are saved. It does not collect credentials or make OAuth requests.

### Implementation plan / requirements to unlock integration

1. Add or link the actual bot source repository and identify its runtime, framework, command registry, permissions, and persistence layer.
2. Add a server-side web service alongside the bot (or provide a documented bot API) for Discord OAuth2, secure sessions/CSRF, guild permission checks, validated configuration APIs, rate limits, and audit logs.
3. Connect dashboard controls only to actual bot settings and commands, with migrations and tests appropriate to the existing storage layer.
4. Deploy the static UI and backend separately (or serve the UI from the backend), configure OAuth redirect URLs and secrets in the hosting provider, and verify authorization and persistence end-to-end.

No tokens, OAuth credentials, or database secrets belong in browser code or Git. Do not configure production OAuth until the server-side service exists.

## Publish the static site with GitHub Pages

1. Push these files to the repository.
2. Open **Settings > Pages** and select **Deploy from a branch**, branch `main`, folder `/ (root)`.
3. The site includes `index.html`, `dashboard.html`, `terms.html`, and `privacy.html`.

GitHub Pages hosts static files only; it is not the dashboard backend.
