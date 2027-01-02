<!-- locale: en-GB-oxendict -->
<!-- reasoning: inductive -->

# Bot protection

Most traffic to a public site is automated. Some of it is welcome (search engines,
accessibility tools, uptime monitors), some is negotiable (AI training crawlers, AI
assistants fetching pages for users), and some is hostile (scrapers that ignore every
rule, credential stuffing, inventory hoarding). Bot protection sorts these apart and
treats each group on purpose.

## Layers of defence

```mermaid
flowchart LR
    V["Visitor"] --> E{"Edge: WAF and bot management"}
    E -->|"verified bot<br/>(Web Bot Auth / RFC 9421)"| P{"Published preferences<br/>robots.txt + Content-Usage"}
    E -->|"likely human"| S["Site"]
    E -->|"likely bad bot"| B["Block or challenge"]
    P -->|"allowed purpose"| S
    P -->|"disallowed purpose"| B
    S --> R["Origin rate limits<br/>and consumption quotas"]
```

1. **Say what you want (SAI-O-07).** Publish preferences in `robots.txt`. The IETF AI
   Preferences working group's vocabulary adds a `Content-Usage` line (for example
   `train-ai=n`). Cloudflare's Content Signals Policy adds a `Content-Signal` line that
   separates search, AI input and AI training. Name the AI crawlers you disallow, such as
   GPTBot, ClaudeBot, CCBot, Google-Extended, Applebot-Extended, Bytespider and
   meta-externalagent. Preferences are honoured only by crawlers that choose to honour
   them, so treat them as a statement, not a control.
2. **Know who is asking (SAI-O-06).** Verified bots can now sign their requests with HTTP
   Message Signatures (RFC 9421) under the IETF Web Bot Auth work, which uses a
   `Signature-Agent` header. A CDN that checks those signatures can tell a real crawler
   from an impostor using its user-agent string. Combine that with the CDN's bot score and
   its verified-bot categories (Cloudflare distinguishes "AI Crawler", "AI Assistant" and
   "AI Search", among others).
3. **Enforce at the edge (SAI-O-06).** Block or challenge what the preferences disallow,
   and what scores as automated without being verified. Do it before the request reaches
   the origin.
4. **Bound what gets through (SAI-O-05).** Rate-limit per client and per route, and cap
   expensive operations. This matters most for AI endpoints, where one request can cost
   thousands of tokens.
5. **Publish a way to report problems (SAI-O-08).** A `security.txt` (RFC 9116) with a
   current `Expires` date, plus HSTS and a Content-Security-Policy.

## The reference configurations

`configs/edge/` holds working versions of each step:

| File | What it does |
|---|---|
| `robots.txt` | AI crawler groups, `Content-Usage` and `Content-Signal` lines |
| `security.txt` | RFC 9116 contact and expiry |
| `nginx/secure-ai.conf` | TLS 1.3 with hybrid ML-KEM groups, hardening headers, rate limits, AI user-agent blocking |
| `caddy/Caddyfile` | The same for Caddy |
| `cloudflare.md` | Dashboard and rule settings for Cloudflare's bot management, AI crawl control and AI Security for Apps |

## Protecting AI endpoints themselves

A public chatbot or inference API is also a target. Put it behind the same edge, and add:

- authentication for every caller, with per-identity quotas (SAI-O-05);
- request-size and token limits before the model sees the request;
- where available, a model-aware firewall that scores prompts for injection and personal
  data (Cloudflare's AI Security for Apps exposes fields such as an injection score and
  detected PII categories for rules to act on);
- logging of prompts and responses under the core logging control (SAI-C-10).

## Checking a site

`sait site https://example.com`, or "Check a website" in the app, reads a site's
`robots.txt`, `security.txt` and response headers, and reports which CDN, if any, fronts
it. It sends a handful of ordinary HTTPS requests and nothing else.
