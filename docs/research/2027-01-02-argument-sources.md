# Sources behind the arguments

- Date: 2027-01-02
- Scope: the grounds that the overlay and the underlay give for their controls, new in
  catalogue 2027.01.02 ([ADR 0008](../adr/0008-layer-reasoning.md)).
- Method: each source below was looked up on the date above. CVE descriptions come from the
  National Vulnerability Database's API and paper abstracts from arXiv's.

Treat every fact here as true on the date above, and check it again before you rely on it.

## Overlay: what was observed

| Source | What it supports | Control |
|---|---|---|
| [CVE-2025-32711](https://nvd.nist.gov/vuln/detail/CVE-2025-32711) | AI command injection in Microsoft 365 Copilot discloses information over a network | SAI-O-01, SAI-O-14 |
| [arXiv:2302.12173](https://arxiv.org/abs/2302.12173) | Indirect prompt injection shown against real systems, such as Bing Chat | SAI-O-01 |
| [arXiv:2510.09023](https://arxiv.org/abs/2510.09023) | Adaptive attacks bypass 12 defenses, most with a success rate above 90% | SAI-O-01, SAI-O-13 |
| [Embrace The Red, 2024-01-14](https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/) | Tag characters are often not drawn, and language models read them | SAI-O-02 |
| [CVE-2021-42574](https://nvd.nist.gov/vuln/detail/CVE-2021-42574) | Bidirectional controls show code in another order than compilers read it | SAI-O-02 |
| [CVE-2023-29374](https://nvd.nist.gov/vuln/detail/CVE-2023-29374), [CVE-2024-5565](https://nvd.nist.gov/vuln/detail/CVE-2024-5565) | LangChain and Vanna ran Python code supplied through a prompt injection | SAI-O-03 |
| [CVE-2025-53773](https://nvd.nist.gov/vuln/detail/CVE-2025-53773) | Command injection in GitHub Copilot and Visual Studio leads to local code execution | SAI-O-04 |
| [CVE-2025-55284](https://nvd.nist.gov/vuln/detail/CVE-2025-55284) | Claude Code before 1.0.4: an overly broad list of safe commands let a file be read and sent out without confirmation | SAI-O-04, SAI-O-14 |
| [Sysdig, 2024-05-06](https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack) | Stolen cloud credentials used to run language models | SAI-O-05 |
| [Cloudflare, 2025-08-04](https://blog.cloudflare.com/perplexity-is-using-stealth-undeclared-crawlers-to-evade-website-no-crawl-directives/) | A crawler that used a browser's user agent, changed networks, and ignored or did not fetch robots.txt | SAI-O-06, SAI-O-07 |
| [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309) | "These rules are not a form of access authorization." | SAI-O-07 |
| [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) | Reporting channels are often lacking, so vulnerabilities may go unreported | SAI-O-08 |
| [arXiv:2402.07867](https://arxiv.org/abs/2402.07867) | Five malicious texts for each question reach a 90% success rate among millions of texts | SAI-O-09 |
| [Embrace The Red, 2024-09-20](https://embracethered.com/blog/posts/2024/chatgpt-macos-app-persistent-data-exfiltration/) | Instructions stored in ChatGPT's memory kept sending data out in later conversations | SAI-O-09 |
| [CVE-2025-49596](https://nvd.nist.gov/vuln/detail/CVE-2025-49596), [CVE-2025-6514](https://nvd.nist.gov/vuln/detail/CVE-2025-6514) | MCP Inspector had no authentication between client and proxy; mcp-remote ran commands from an untrusted server | SAI-O-10 |
| [arXiv:2307.06865](https://arxiv.org/abs/2307.06865) | Simple attacks reveal prompts with high probability, across 11 models | SAI-O-11 |
| [Cisco, 2025-09-01](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama) | 1,139 exposed Ollama servers, 214 of them answering with a live model | SAI-O-12 |
| [CVE-2024-37032](https://nvd.nist.gov/vuln/detail/CVE-2024-37032) | Ollama before 0.1.34 did not validate a digest used in a path | SAI-O-12 |
| [NIST, 2025-01-17](https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations) | New attacks raised the success rate from 11% to 81%; 25 attempts raised the average from 57% to 80% | SAI-O-13 |

## Underlay: what the premises rest on

- FIPS 203, section 3.2: the security of ML-KEM "is based on the presumed hardness" of the
  Module Learning With Errors problem. The argument for SAI-U-01 therefore calls its first
  premise presumed, not proved.
- FIPS 204, section 3.2: the security of ML-DSA is based on the same problem and on
  SelfTargetMSIS, a nonstandard variant of the Module Short Integer Solution problem.
- RFC 9846 (July 2026) is the current TLS 1.3 specification and obsoletes RFC 8446. The
  catalogue cited RFC 8446 for SAI-U-02 and SAI-U-10 and now cites RFC 9846.
- The inequality behind SAI-U-11 is from Mosca,
  [IACR ePrint 2015/1075](https://eprint.iacr.org/2015/1075).

## Limits

- The accounts by Cloudflare and Sysdig are each one company's own. Cloudflare sells a
  product that blocks such crawlers, and the $46,000 a day is Sysdig's estimate of a worst
  case, not a bill.
- The observations were chosen because they can be checked, not by a systematic search. They
  show that something happens, not how often.
- The signs in the core's arguments have no sources. They are what an assessor looks for on
  the system itself.
- MITRE ATLAS has no address for a single technique that answers a plain request, so the
  arguments link to its data releases.
