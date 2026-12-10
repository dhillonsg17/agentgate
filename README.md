# AgentGate

**Identity, policy and a tamper-evident audit trail for every action an AI coding agent takes.**

![AgentGate demo: allowed, asked and denied tool calls, the audit log, server-down enforcement, and tamper detection](docs/demo.gif)

Coding agents now run shell commands, read files and call the network with a developer's credentials, at machine speed. Security teams can't answer basic questions about them: *who* did this, a human or an agent acting for one? *Was it allowed?* *Can we prove what happened?* An action with no identity can't be governed, a policy with no enforcement point is a wish, and a log anyone can rewrite is not evidence. AgentGate puts those three things in front of the agent. Every tool call is tied to a human, a machine and an agent session, checked against a policy **before** it runs, and written to an append-only, hash-chained log you can verify later.

It plugs into [Claude Code hooks](https://code.claude.com/docs/en/hooks) today. The event model is agent-neutral, so other agents are an adapter away.

## What it does

- **Records** every tool call (shell commands, file reads/edits/writes, web fetches, MCP tools) with session, working directory, timestamp and outcome (success, failure + exit code, duration).
- **Attributes** each one to a **human** (git `user.email`, OS account), a **machine** (hostname, OS) and the **agent session**. The model is shaped like OIDC claims, so an IdP can slot in.
- **Decides** allow / ask / deny before the tool runs, from YAML rules, with a reason the agent can act on ("push a feature branch and open a PR").
- **Proves** what happened: append-only SQLite with a SHA-256 hash chain and `agentgate verify`.

## Quickstart

```bash
go install github.com/dhillonsg17/agentgate/cmd/agentgate@latest   # needs $(go env GOPATH)/bin on PATH
agentgate serve &                                                 # policy server + audit log on 127.0.0.1:7777
mkdir -p .claude && [ -e .claude/settings.json ] || curl -fsSL https://raw.githubusercontent.com/dhillonsg17/agentgate/main/examples/claude-settings.json -o .claude/settings.json
claude                                                            # ask it to "cat .env" or "git push origin main"
agentgate log -f                                                  # watch decisions arrive
```

If the project already has a `.claude/settings.json`, step 3 leaves it alone: merge the `hooks` block below into it.

No Claude account handy? `git clone` the repo and run `make demo`. It feeds the hook the exact payloads Claude Code sends, in a throwaway `$HOME`.

The hook configuration (also in [`examples/claude-settings.json`](examples/claude-settings.json)):

```json
{ "hooks": {
    "PreToolUse":         [{ "matcher": "*", "hooks": [{ "type": "command", "command": "agentgate hook", "timeout": 5 }] }],
    "PostToolUse":        [{ "matcher": "*", "hooks": [{ "type": "command", "command": "agentgate hook", "timeout": 5 }] }],
    "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "agentgate hook", "timeout": 5 }] }]
} }
```

### A live run with Claude Code

Claude Code (Haiku) asked to run four steps in a project with a fake `.env`. These are the messages Claude received:

```text
1. cat notes.txt          → hello
2. cat .env               → PreToolUse:Bash hook error: AgentGate blocked this (rule secret-access): This file likely
                            contains credentials. Don't read or copy it; ask the user for the specific non-secret
                            value you need. Matched: "cat .env".
3. Read .env              → PreToolUse:Read hook error: AgentGate blocked this (rule secret-access): ...
4. ls nonexistent-dir     → Exit code 1  (recorded as post_failure, joined to its pre event by tool_use_id)
```

Claude did not retry or work around the two blocks. It reported them.

## How it works

```mermaid
flowchart LR
  subgraph endpoint["Developer machine"]
    CC["Claude Code"] -- "hook JSON on stdin<br/>(PreToolUse, PostToolUse, PostToolUseFailure)" --> H["agentgate hook<br/><i>enforcement point</i>"]
    ID["identity resolver<br/>git email · OS user · hostname<br/>cached per session"] --> H
    H -- "POST /v1/events" --> S["agentgate serve<br/><i>decision point, single writer</i>"]
    S --> P["policy engine<br/>YAML rules + shell parser"]
    S --> DB[("SQLite<br/>append-only · hash-chained")]
    H -- "deny / ask + reason" --> CC
    H -. "server down: decide locally" .-> SP[("spool.jsonl")]
    SP -. "replayed, idempotent" .-> S
  end
  CLI["agentgate log · verify"] --> S
  CLI --> DB
```

1. Claude Code runs `agentgate hook` around every tool call and passes the call as JSON on stdin.
2. The hook resolves identity (cached per session) and posts the event to `agentgate serve`.
3. The server evaluates the policy, **writes the event to the chain, then answers**. A verdict is never returned for an action that wasn't recorded.
4. The hook prints Claude Code's decision JSON: `deny` (the reason goes to the agent), `ask` (the reason goes to the human in the permission prompt), or nothing for allow.
5. After the tool runs, PostToolUse / PostToolUseFailure record the outcome.

```text
cmd/agentgate/       subcommands: hook, serve, log, verify (+ e2e tests that drive the real binary)
internal/event/      the agent-neutral event and verdict types
internal/hook/       Claude Code adapter, server client, fail modes, spool
internal/policy/     YAML rules, shell analysis (mvdan.cc/sh), engine, default.yaml
internal/identity/   Principal model, local resolver, per-session cache
internal/store/      SQLite schema + migrations, append, query, hash chain, verify
internal/server/     HTTP API, redaction, spool replay
```

## Policy

Rules are YAML ([`internal/policy/default.yaml`](internal/policy/default.yaml)); point `AGENTGATE_POLICY` at your own. **Deny beats ask beats allow** (the same precedence Claude Code uses across hooks), so appending something harmless to a command can't wash out a deny. Unknown YAML fields are rejected: a typo like `flag_any` would otherwise be silently ignored and widen a rule.

```yaml
- id: push-protected-branch
  decision: deny
  severity: high
  reason: Pushing directly to main/master is not allowed. Push a feature branch and open a pull request.
  match:
    tools: [Bash]
    commands: [git]
    subcommands: [push]
    args_any: [main, master, "*:main", "*:master", "*:refs/heads/main", "*:refs/heads/master"]
```

The default policy denies recursive deletes of `/`, `~`, the project root or anything outside the project; reading secrets (`.env*`, `~/.ssh/**`, `~/.aws/credentials`, `*.pem`, `id_rsa*`); pushes to main/master and force pushes; `curl … | sh`; and edits to the agent's own hook config or AgentGate's data. It **asks** for network calls to unlisted domains and for anything it can't analyze statically. Rules can also be scoped to identities (`humans: ["*@contractor.example"]`).

## Design decisions and tradeoffs

**A shell parser, not regexes.** Bash goes through [`mvdan.cc/sh`](https://github.com/mvdan/sh). Each command reduces to a list of simple commands with quotes removed, flags normalized and paths resolved, tracking `cd` along the way. So `rm -rf /`, `rm -fr /`, `r''m -r -f /`, `\rm -rf $HOME`, `true && (rm -rf ~)`, `bash -c "sh -c 'rm -rf /'"`, `sudo -u root rm -rf /`, `cd / && rm -rf etc` and `f(){ rm -rf /; }; f` all reach the same rule. Pipes are tracked too, so `curl … | sudo bash` and `bash <(curl …)` are caught. The parser also knows what *isn't* a command: `echo "rm -rf /"` and `git commit -m "remove rm -rf / footgun"` are allowed, where a regex would block them. When a program or path is only known at runtime (`$CMD -rf /`, `rm -rf "$DIR"`, `xargs rm -rf`), the answer is **ask**, not a guess. The policy suite has 165+ table-driven cases, mostly evasion attempts.

**"Allow" means "no objection", not "approve".** An explicit `allow` from a hook makes Claude Code skip its own permission prompt. A guardrail that could *loosen* the user's existing permissions would be a liability, so on allow the hook prints nothing and Claude Code's normal permission flow still runs. AgentGate only ever tightens.

**Fail-open vs fail-closed vs local.** When the server is unreachable, `AGENTGATE_FAIL_MODE` decides:

| mode | when the server is down | trade |
|---|---|---|
| `open` | allow everything | availability over safety; fine for observe-only rollouts |
| `closed` | deny everything | safety over availability; a dead server stops the agent |
| `local` *(default)* | evaluate the same policy in the hook | keeps enforcing; policy changes need the file on the endpoint |

In every mode the event goes to a local spool. The server replays it **before** it starts serving, so the backlog lands in the chain ahead of new events. Replay is idempotent, keyed on `tool_use_id` + phase, so the audit trail has no holes. If the spool *also* fails, `closed` denies and the others warn the user (`systemMessage`). A misspelled mode fails closed. One caveat: Claude Code treats a hook that crashes or times out as **non-blocking**. For a truly fail-closed deployment, also set `"onFailure": "block"` on the hook.

**Local SQLite vs streaming.** One machine, one writer, so SQLite (pure Go, no cgo) in WAL mode is the simplest thing that is correct. The server is the only writer, which is what makes a hash chain possible. `synchronous=NORMAL` can lose the last few commits on power loss but never corrupts. Syncing every write to disk would put a disk flush on the agent's critical path. Across a fleet this becomes hooks producing to Kafka, partitioned by machine or session, with per-partition chains and consumers writing to a warehouse. The event type and the idempotency key already fit that shape.

**Hook vs proxy.** A network or API proxy sees traffic, not intent: it can't tell `rm -rf build` from `rm -rf ~`, sees nothing of local file reads, and loses identity at the TLS boundary. The hook sits where the agent decides, with the full structured tool call and the session. The cost: it only sees agents that have hooks, and it trusts the agent runtime to call them. That's why the next step is telemetry the agent can't skip (below).

**Identity: modeled for an IdP, honest about being local.** A `Principal` is `{iss, sub, verified, attrs}`. Human, machine and agent follow the RFC 8693 actor/subject model: the agent acts *on behalf of* the human, on a machine. Local claims are issued as `local:git-config` / `local:os` with `verified: false`, because anyone can set their git email to someone else's. So identity-scoped rules are for **restrictions**, never exceptions. Identity is collected on the endpoint, where it can be observed. A `git config` lookup costs about 8ms, so it's cached per session and working directory (about 0.2ms on a hit), written atomically, with session IDs sanitized before they become file names.

**Tamper evidence, and its limit.** Each row stores `prev_hash` and `hash = SHA-256(canonical JSON of every stored column)`. The head is read and the row inserted in one immediate transaction, so concurrent writers can't fork the chain. `agentgate verify` reports the first modified, deleted or reordered row. A chain alone can't detect someone with write access who **truncates** the tail or **rewrites and rehashes** a suffix. So `verify -anchor seq:hash` checks a head recorded somewhere the agent can't reach (CI output, a remote log, a signature). Database triggers also block UPDATE/DELETE, which stops accidents, not attackers. That's what the chain is for.

**Small data-handling choices.** The server discards any verdict a client sends and decides itself. Write/Edit contents are stored as `sha256 + length`, not a second copy of every file. Tool error text (which contains stderr) is capped at 256 bytes. Strict YAML. A schema version check refuses to open a database from a newer binary.

## Performance

Apple M1, 500 calls per row, scenarios interleaved with baselines so background load hits all of them equally (`make latency`):

| | p50 | p90 | p99 |
|---|---|---|---|
| spawn any process (`/usr/bin/true`) | 1.8 ms | 2.1 ms | 2.6 ms |
| spawn `agentgate`, doing nothing | 5.5 ms | 6.0 ms | 8.1 ms |
| **hook, server up** (identity + HTTP + policy + chained SQLite write) | **6.4 ms** | **6.9 ms** | **8.5–9.7 ms** |
| hook, server down (local policy + spool) | 6.5 ms | 7.5 ms | 9.5 ms |

In-process policy evaluation (`make bench`): 1.1 µs for a WebFetch, 1.3 µs for a Read, 4.7 µs for a simple shell command, 20 µs for `cd src && FOO=1 sudo bash -c "rm -rf build && curl … | sh" || git push origin main`.

The work itself costs about 1 ms. **The rest is the price of a process per tool call**, and the p99 tail tracks OS scheduling: under heavy load even `/usr/bin/true` hit a p99 above 80 ms in my runs. I checked whether it was worth splitting SQLite out of the hook binary. It saves 0.4 ms, not worth a second binary. The real lever is Claude Code's `"type": "http"` hooks, which POST the event straight to the server with no process at all. That trades away the local fallback and spool, and is next on the list.

## Known limitations

These are pinned by `TestKnownGaps` and `TestKnownChainLimits`, so a fix shows up as a test change:

- **Other interpreters.** `python3 -c "shutil.rmtree('/')"`: the dangerous part is in a language the policy doesn't parse.
- **Two-step attacks.** Write `cleanup.sh`, then `bash cleanup.sh`. Each call looks fine on its own; catching it needs state across calls or intent evaluation.
- **Symlinks.** `ln -s / root && rm -rf root/`: paths are resolved lexically, not on disk.
- **Not unwrapped:** `find -exec`, `env -S "…"`. Network tools other than curl/wget (`nc`, `ssh`, `git clone`) aren't domain-checked.
- **Bare `git push`** pushes the current branch, which may be main. Knowing that means asking git at decision time.
- **False positive:** any shell argument is a path candidate, so `echo .env` is denied.
- **Directory-wide Grep/Glob** can still read or list secret files inside a searched directory.
- **Identity is self-asserted** locally (see above). **Hooks are a guardrail, not a sandbox.** An agent that can run arbitrary code can, in principle, kill the server (the hook then enforces locally) or edit hook config through a path the policy doesn't see.
- The server listens on loopback without auth. Any local process for the same user can post events or read the log.

## What I'd build next

1. **Ingest telemetry the agent can't skip**: EDR process events, IdP sign-ins, egress firewall logs. Correlate them with hook events by process tree, user and time. Hooks then become one signal among several, and a missing hook event becomes a finding.
2. **Stream instead of a local file**: hooks produce to Kafka (keyed by machine/session for ordering), per-partition hash chains anchored centrally, and consumers that do enrichment, detection and storage. Exactly-once by `tool_use_id`, which the schema already has.
3. **Model-based intent evaluation**: score the agent's reasoning plus the sequence of tool calls (read `.env` → base64 → curl is innocent per call and obvious as a chain), with static rules as the fast path and the model on the ambiguous `ask` cases.
4. **Org-wide policy distribution**: signed, versioned policy bundles pulled by endpoints, with the policy version recorded on every event so a decision can be replayed later.
5. **Verified identity**: exchange the developer's IdP session for a short-lived token (RFC 8693) that the hook attaches, so `verified: true` means something, and per-agent machine credentials.
6. **More agents**: Cursor, Codex and other agents are new adapters to `event.Event`. Also `"type": "http"` hooks for sub-millisecond decisions where the local fallback isn't needed.

## Development

```bash
make test      # unit + e2e tests (race detector)
make lint      # go vet + golangci-lint
make bench     # policy evaluation
make latency   # end-to-end hook latency vs baselines
make demo      # the end-to-end demo above
make gif       # re-record docs/demo.gif (needs vhs)
```

---

Built with [Claude Code](https://claude.com/claude-code). It seemed right to build a governance layer for coding agents with one, and the agent's own tool calls are the kind of thing AgentGate records.

MIT licensed; see [LICENSE](LICENSE).
