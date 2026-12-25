# Oxi Browser Use extension

Minimal Manifest V3 extension that gives the local `oxi-browser-use` host access to agent-owned
tabs. It talks only to the native host `ai.nddev.oxi.browser_use`.

| Module | Responsibility |
|---|---|
| `src/background.ts` | Host connection, policy, message routing, update drain |
| `src/protocol.ts` | Wire messages and `part` reassembly |
| `src/policy.ts` | URL, domain, and CDP checks; managed, owner, and host settings |
| `src/groups.ts` | Tab ownership, verified cleanup, `owner_review` quarantine |
| `src/handoff.ts` | Shared personal tab, in-page handoff card, notifications |
| `src/restore.ts` | Debugger attachments, bounded reattach and setup replay |
| `src/contract.generated.ts` | Bindings generated from `crates/oxi-browser-use-contract` |

## Behavior worth knowing

- Agent sessions stay off until the owner or the organization consents, managed policy was read, and
  the host completed the handshake.
- The owner can always pause. Managed policy can switch the extension off, but cannot force it on.
- Protected domains from the owner, managed policy, and the host add up.
- Commands, events, titles, and URLs are withheld while an agent tab shows a protected page. The
  same applies to frames that run in their own process. A screenshot of an unprotected page still
  shows the pixels of a protected site embedded in it, and `Network` events of that page can name
  protected URLs it requests.
- Pressing Cancel in Chrome's debugging bar stops the affected tabs until their session ends.
- An extension cannot see its release channel. It reports `chrome` for every Google Chrome build;
  the host has to tell Beta from Stable.

## Release

```sh
bun run --filter @oxi-browser-use/extension build
cargo run -p oxi-browser-use-tools -- crx-sign --extension-dir packages/extension/dist \
  --key <rsa-2048.pem> --update-url https://<host>/update.xml --out oxi-browser-use.crx
cargo run -p oxi-browser-use-tools -- update-xml --crx oxi-browser-use.crx \
  --codebase https://<host>/oxi-browser-use.crx --out update.xml
```

After a contract change, regenerate the bindings with `ts-bindings --out` and verify them with
`ts-bindings --check`.
