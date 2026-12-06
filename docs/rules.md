# The 14 rules

| Rule | Catches |
|---|---|
| `secret_leak` | AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, npm and PyPI keys, PEM private keys, JWTs, hardcoded passwords |
| `trojan_source_bidi` | bidirectional control characters that make code read differently than it runs |
| `prompt_injection` | instruction-override text aimed at reviewing agents, zero-width and tag-character smuggling |
| `reverse_shell` | `/dev/tcp` shells, netcat `-e`, fifo pipes, socat exec, socket + dup2, PowerShell TCP clients |
| `curl_pipe_shell` | downloads piped into a shell or `Invoke-Expression` |
| `workflow_injection` | untrusted `${{ github.event.* }}` text in `run:` (also via `format`, `toJSON`, brackets or `env`), PR checkouts under `pull_request_target` |
| `command_injection` | shell commands built from strings and input |
| `dangerous_eval` | `eval`, `new Function`, `vm.run*`, string timers, Python `exec` |
| `sql_injection` | SQL built with templates, concatenation, f-strings or `%` |
| `ssrf` | request input choosing a fetch URL or a redirect, plain-http fetches |
| `path_traversal` | request input reaching file APIs, unfiltered `extractall`, diff paths escaping the repo or into `.git` |
| `unsafe_deserialization` | `pickle`, `marshal`, unsafe `yaml.load`, `unserialize`, Java object streams |
| `insecure_config` | TLS verification off, CORS wildcard with credentials, npm install and pack/publish hooks, unpinned actions |
| `symlink_or_submodule` | symbolic links (they can point outside the repo), submodule pointer changes |

Plus **slop heuristics** and the repository's **AGENTS.md policy**. Lines past 8,192 characters are scanned whole; code
nobody can read (a binary or padded file that runs) blocks. Test and doc fixtures and obvious placeholder keys stay at
`info`. Signals name the rule, file, line and a one-line fix, and never echo the matched text.

The rule table itself, pattern by pattern, is `RULES` in `src/scan.js`; `python/gitbills/scan.py` holds the same
patterns, and both test suites check that they match.
