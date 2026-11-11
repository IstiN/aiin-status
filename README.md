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
