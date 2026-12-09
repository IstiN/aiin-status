# aiin-status

Temporary status page for https://aiin.by while the production hosting
provider (ActiveCloud) is recovering from its security incident.

The page is intentionally static and dependency-free.

## Files

- `index.html` — maintenance page
- `CNAME` — custom domain configuration (`aiin.by`)
- `.nojekyll` — disables unnecessary GitHub Pages processing

## DNS required for the temporary page

```text
aiin.by.     A      185.199.108.153
aiin.by.     A      185.199.109.153
aiin.by.     A      185.199.110.153
aiin.by.     A      185.199.111.153
www.aiin.by. CNAME  istin.github.io.
```

After recovery, switch the DNS records back to the production IP
`185.47.152.56`.

## Production monitor

`.github/workflows/monitor.yml` probes the public surface of aiin.by every 10 minutes
(api, billing, platform, auth, www product_config, drive 401, obs healthz, CORS
preflight, driveSync config) and sends a Telegram message when a probe still fails
after a 20 s retry. Script: `monitor/monitor_probes.sh`. Logs are public, so nothing
secret is printed (chat id and token are secrets, masked).

- Settings: secrets `TELEGRAM_BOT_TOKEN` and `AIN_TG_CHAT_ID`.
- `.github/workflows/keepalive.yml` re-enables the workflows monthly so GitHub's
  60-day inactivity auto-disable never stops the monitor.
- Moved here from the private IstiN/aiin repo (public repos get free Actions minutes).
