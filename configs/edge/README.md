# Web edge reference configuration (overlay)

Read-only evidence: `sait site https://your.host` (SAIT-SITE-OVL-01 to 04,
SAIT-SITE-UND-01/02).

| File | What it does | Controls |
|---|---|---|
| `robots.txt` | AI-use preferences: no training (IETF `Content-Usage: train-ai=n` and Cloudflare `Content-Signal`), search and user-requested answers allowed; training crawlers disallowed by name | SAI-O-07 |
| `security.txt` | RFC 9116 disclosure contact with an `Expires` field less than a year away | SAI-O-08 |
| `nginx/secure-ai.conf` | TLS 1.3 with hybrid ML-KEM groups, security headers, prompt-size bounds, per-address rate limits, training-crawler refusal, model server on loopback | SAI-O-05, SAI-O-07, SAI-O-08, SAI-O-12, SAI-U-02, SAI-U-10 |
| `caddy/Caddyfile` | The same for Caddy (post-quantum by default in 2.10+; rate limiting needs a plugin) | as above |
| `cloudflare.md` | AI Crawl Control, bot management, Web Bot Auth, WAF rules for AI Security for Apps (prompt injection, PII, unsafe topics), rate limiting, TLS | SAI-O-05, SAI-O-06, SAI-O-07, SAI-U-02 |

## Why three layers of bot control

1. **Preference** (`robots.txt`): tells honest crawlers what you allow. RFC 9309
   says it is not access control.
2. **Identity** (Web Bot Auth, verified-bot lists, reverse DNS): lets you treat a
   *verified* agent differently from something that only claims a name.
3. **Enforcement** (WAF rules, rate limits, challenges): stops whatever ignores 1
   and fails 2.

User-Agent matching (nginx, Caddy) covers only the first layer against honest
crawlers. Anything that matters needs layers 2 and 3.

CI runs `nginx -t` on the nginx file, with the post-quantum groups removed because
the runner's OpenSSL predates them. The Caddyfile is not machine-validated in CI;
run `caddy validate` before deploying it.
