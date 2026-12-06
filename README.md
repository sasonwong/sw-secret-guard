# sw-secret-guard

Credential masking at the model request boundary, for **pi** and **OpenCode**.

One core, two thin adapters. The core finds credentials in the outgoing request, swaps each value for a deterministic placeholder, and restores the real value only when a tool writes a file or calls an MCP tool.

| Host | Entry | Request hook | Restore point |
|---|---|---|---|
| pi | `src/pi.ts` | `before_provider_request` | `tool_call` |
| OpenCode | `src/opencode.ts` | `context` / `compaction` / `generate` / `title` | `execute.before` |

## What it masks

- `.env` lines: `API_KEY={{API_KEY_<hash>}}`, structure and safe values kept
- PEM private keys
- JSON/YAML/TOML `password`, `token`, `secret`, `api_key`, ... fields
- URL credentials and `?token=` query values
- `.netrc` passwords
- `Authorization`, `Bearer`, `Basic` headers
- Well-known key shapes: OpenAI, GitHub, GitLab, AWS, Slack, Google, Hugging Face, PyPI, npm, SendGrid, DigitalOcean, xAI, JWT
- Any value already seen in this process when it reappears elsewhere

Objects are walked recursively, so provider payloads are covered as a whole. Signed thinking/reasoning blocks and encrypted/signature fields (`signature`, `encrypted_content`, `data`, ...) are left untouched so providers do not reject the request.

## Placeholders

`{{KIND_<10 hex>}}` is a placeholder, not a value. Same input, same placeholder: the HMAC key is persisted, so placeholders survive restarts, stay stable across hosts and do not break prompt caching.

- File edits, `write`, `patch` and MCP tool arguments: restored to the real value before the tool runs.
- Shell tools (`shell`, `bash`, `powershell`): rejected with a hint to use `$VAR` / `source .env`.
- Web tools (`webfetch`, `websearch`): rejected.
- Read-only tools (`read`, `grep`, `find`, `ls`, ...) leave placeholders; code runners (`execute`, `task`, `codemode`) leave them too, and nested tool calls restore on their own.
- A placeholder in a file path: rejected.
- An unknown placeholder: fail closed. Re-read the file in a new session.

## Revealing a value to the user

The model never sees a credential value, so it cannot paste one into an answer on its own. On pi, a fenced `reveal` block is resolved when the assistant message ends:

````markdown
```reveal
http://localhost:3000/?token={{TOKEN_<hash>}}
```
````

Known placeholders inside the block are replaced and the fence is removed. Placeholders outside it stay masked. The stored answer contains the real value; the next provider request masks it again. OpenCode has no output hook, so there the value is handed over through the tool output or a file.

## Install

Not published to npm (`"private": true`). Clone it and point both hosts at the checkout.

```bash
git clone https://github.com/sasonwong/sw-secret-guard
```

**pi** — the package declares `pi.extensions`, so pi needs only the path:

```bash
pi install /path/to/sw-secret-guard
```

**OpenCode** — `plugins` accepts a package directory:

```json
{
  "plugins": ["/path/to/sw-secret-guard"]
}
```

## State

The HMAC key is generated on first use:

```
$XDG_STATE_HOME/secret-guard/key   (or ~/.local/state/secret-guard/key)
```

Mode `0600`. Delete it to rotate; every placeholder changes, and old placeholders fail closed. A legacy key at `~/.local/state/opencode/secret-guard.key` is read and copied once.

## Limits

- Not a sandbox. Encoding a value (`base64`, `xxd`, a script) or posting a file (`curl -d @.env`) bypasses the patterns.
- Only provider requests are masked. Local session stores, logs and the TUI still hold real values.
- Patterns are heuristics. An unknown credential shape in plain prose can pass; a false positive only replaces text with a placeholder.
- The guard runs inside the host process with its permissions. Load it only from a source you trust.

## Development

```bash
bun test
```

- `src/mask.ts` — masking, placeholder map, restore policy. Host-agnostic.
- `src/pi.ts`, `src/opencode.ts` — adapters only; they translate host hook shapes.

Adapters cannot be unit-tested outside a host: `@opencode/plugin` and `@earendil-works/pi-coding-agent` are provided by the host process and are not dependencies.

## Repository hygiene

Examples, tests and docs use placeholders and obviously fake values only. Do not commit a hostname, a real user path, an account or directory ID, a credential, or measured data; keep those in a private repository or an untracked note.

## License

MIT — see [LICENSE](LICENSE).
