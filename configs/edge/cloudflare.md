# Cloudflare: bot protection and AI security at the edge

How to enforce the overlay layer (SAI-O-05 to SAI-O-08, SAI-U-02, SAI-U-10) when a
site or AI API is served through Cloudflare. Field names were checked against
Cloudflare's documentation on 2026-12-11. Plans and product names change: confirm
each item in your dashboard before relying on it. Nothing here needs an API token;
make every change in the dashboard and review it in the audit log.

## 1. Crawlers and bots (all plans unless noted)

| Setting | Where | Recommendation |
|---|---|---|
| AI Crawl Control | Dashboard: AI Crawl Control | Block the crawlers that train models, allow AI search and user-initiated fetches that you want, and watch its robots.txt-compliance view for crawlers that ignore your file |
| Managed robots.txt / Content Signals | AI Crawl Control, or Security > Bots | Let Cloudflare add the `Content-Signal` line, or serve `configs/edge/robots.txt` yourself (not both) |
| Bot Fight Mode (Free), Super Bot Fight Mode (Pro, Business) | Security > Bots | On for sites; on API hostnames, test first, because API clients cannot solve challenges |
| Bot Management (Enterprise) | Security > Bots | Use the bot score in custom rules (below) |
| Web Bot Auth | Automatic | Cloudflare verifies HTTP Message Signatures (RFC 9421) from signed agents and sets `cf.bot_management.verified_bot`. Prefer it to User-Agent or IP allow-lists |

## 2. WAF custom rules

Each rule is an expression with an action. The verified-bot category values include
`"AI Crawler"`, `"AI Assistant"` and `"AI Search"`.

| Purpose | Expression | Action | Plan |
|---|---|---|---|
| No AI training crawlers anywhere | `(cf.verified_bot_category eq "AI Crawler")` | Block | Any plan with custom rules |
| Unverified automation on the AI API | `(starts_with(http.request.uri.path, "/v1/") and cf.bot_management.score lt 30 and not cf.bot_management.verified_bot)` | Managed Challenge, or Block for API-only hosts | Enterprise Bot Management |
| Prompt injection (AI Security for Apps) | `(cf.llm.prompt.injection_score lt 20)` | Block (start in Log) | Enterprise add-on |
| Personal data in prompts | `(cf.llm.prompt.pii_detected)` | Block or Log, per your data policy | Enterprise add-on |
| Unsafe topics | `(cf.llm.prompt.unsafe_topic_detected)` | Block or Log | Enterprise add-on |
| Oversized prompts | `(cf.llm.prompt.token_count gt 8000)` | Block | Enterprise add-on |

AI Security for Apps (formerly Firewall for AI) scans only endpoints labelled `cf-llm`
and JSON request bodies. In `cf.llm.prompt.injection_score` (1 to 99), **lower means
more likely an attack**. Start every detection in Log mode, read what it would have
blocked, then switch it to Block. Classifiers miss things: keep the design controls
(SAI-O-01, SAI-O-04) in the application as well.

## 3. Rate limiting rules (SAI-O-05)

- Match the API path, for example `starts_with(http.request.uri.path, "/v1/chat")`.
- Count per IP address on every plan. On plans that support more characteristics,
  count per API-key header or JA4 fingerprint instead, so that clients behind NAT
  don't share a limit.
- Return `429` with a `Retry-After` header. Count token spend in the application or
  in Cloudflare AI Gateway; a request counter does not see tokens.

## 4. TLS (underlay)

- SSL/TLS > Edge Certificates: minimum TLS version 1.2, TLS 1.3 on, HSTS on (after
  confirming every subdomain serves HTTPS).
- Cloudflare offers X25519MLKEM768 to browsers by default. Use **Full (strict)** to
  the origin, and give the origin a post-quantum-capable TLS stack
  (`configs/edge/nginx`, `configs/edge/caddy`).
- Check the result from outside with `sait site https://your.host`. Behind a
  TLS-inspecting proxy, the result describes the proxy.

## 5. Applications that call model providers

Put outbound model calls through an AI gateway (Cloudflare AI Gateway or your own)
to get one place for logging (SAI-C-10), per-key rate and spend limits (SAI-O-05),
caching, and data-loss-prevention or guardrail checks. Use authenticated gateways,
and keep provider keys in the gateway, not in the clients (SAI-C-07).
