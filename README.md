# Sentinel

Sentinel is a Discord security bot that monitors raids, spam, malicious links,
and server activity. The repository includes the bot runtime, a read-only
authenticated dashboard, and a static website with the service's legal pages.

- [Terms of Service](terms.html)
- [Privacy Policy](privacy.html)

## Run the bot

Requirements: Python 3.10 or later and a Discord bot token.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Set `DISCORD_TOKEN` in `.env`. The dashboard requires a unique
`DASHBOARD_USERNAME` and a strong `DASHBOARD_PASSWORD`; set
`DASHBOARD_ENABLED=false` if you do not want to run it. Never commit `.env`.
Start the bot with:

```powershell
python main.py
```

## Dashboard

The authenticated, read-only dashboard is served by the bot. Its HTML template
is [sentinel/administration/templates/dashboard.html](sentinel/administration/templates/dashboard.html);
the FastAPI server and live data integration are in
`sentinel/administration/dashboard.py`. It displays host metrics, connected
servers, and recent security incidents. It does not expose moderation controls.

On Railway, the dashboard binds to Railway's `PORT` and `0.0.0.0` by default.
Use Railway's HTTPS domain and configure dashboard credentials as service
variables before enabling it. GitHub Pages is static hosting and cannot serve
the authenticated live dashboard.

## Publish the static website

The GitHub Pages workflow deploys the root `index.html`, `terms.html`, and
`privacy.html` files. In the repository settings, enable **Pages > Deploy from
a branch**, select `main`, and choose the root folder. The workflow also runs
automatically on pushes to `main`.
