# Security, Ownership & Operational Invariants

1. **Zero unauthenticated TCP listeners:** Local control sockets and per-session CDP WebSockets bind strictly to private `0700`/`0600` `AF_UNIX` paths owned by the invoking user (rejecting symlinks and oversized `sun_path`). CDP WebSocket upgrades reject any request carrying an HTTP `Origin` header (`403 Forbidden`) and require an unguessable 128-bit per-session token.
2. **Task-authenticated cross-device authorization:** Cross-device routing executes over authenticated SSH/Unix tunnels with explicit caller device and task identity (`TaskIdentity`). Unauthorized callers (arbitrary untrusted CI jobs or external client hosts) are rejected fail-closed.
3. **Strict creation-time tab ownership & mandatory verified cleanup:**
   - Agents operate inside created tab groups anchored by creation-time proof (`storage.session` + `SHA-256(generation)` reclaim digest).
   - User-owned pre-existing tabs remain invisible and untouchable unless the owner explicitly hands off or shares a tab.
   - Closing a session ungroups tabs before removing the last tab (preventing Chrome Saved Tab Group ghosts) and verifies against Chrome's live tab list before returning `closed`; any surviving tab returns fail-closed `CleanupUnconfirmed`.
   - Unverified restored groups after a browser restart are never auto-deleted; they are surfaced as explicit `owner_review` diagnostics for safe manual or verified-generation handling.
   - Pause marks all verified sessions for cleanup before the first registry save. A failed cleanup reschedules the one-shot alarm while work remains. Repeating pause retries unfinished sessions. Every retry rechecks live ownership and leaves unrelated active sessions and owner-claimed tabs alone.
   - After an abort, executor helpers share a 250 ms disposal budget. A failed or overdue disposal returns `cleanup_unconfirmed` in the error message and prevents session reuse. The executor requests reconciliation through the session close hook (code `4000` on the Unix transport). This request does not confirm tab removal. Without a close hook, the executor leaves the external browser open.
4. **Fail-closed credential, cookie & privilege boundaries:**
   - Rejects `Network.getAllCookies`, browser-wide `Storage.getCookies`, `Storage.setCookies`, `Network.clearBrowserCookies`, `Network.clearBrowserCache`, `Browser.*` (except safe metadata/window lookup), foreign `Target.*`, and `chrome-extension://` navigation/history traversal.
   - Executor subprocesses launch with `env_clear()` (preserving only scoped session temp dir) and enforce `realpath` artifact containment.
   - Screenshot writes reject symbolic links and require a single-link regular file. On POSIX the executor verifies the descriptor owner and sets and checks mode `0600` before truncating or writing a new or existing file.
   - Owner-configured protected/private domains block automation, observation, and capture fail-closed.
5. **No restriction bypasses:** Never bypass browser security sandboxes (`chromiumSandbox: true` enforced in all E2E tests), OS/MDM restrictions, or anti-bot/CAPTCHA checks. Human verification uses explicit `handoff()` / `notifyOwner()`.
6. **Non-disruptive updates & instant rollback:** Never force-restart active Chrome sessions (`RelaunchNotification` never set to forced). Host and extension updates serialize with active session admission (`Handoff`) and support one-step `previous`/`current` rollback.
