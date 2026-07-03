# Application Security Review — tmux

**Scan commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| high | cmd-detach-client.c | Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E |
| medium | client.c | Client-side command injection via lock-command executed with system(3) |
| high | control.c | Read-only ACL users can execute arbitrary tmux commands through control mode |
| medium | cmd-attach-session.c | Read-only attachers can poison the shared session environment inherited by later owner processes |
| high | cmd-send-keys.c | Read-only client ACL bypass via send-keys -c targeting a writable client |
| high | cmd-switch-client.c | switch-client -r clears CLIENT_READONLY for ACL read-only users |
| medium | server-client.c | remain-on-exit=key pane destruction bypasses read-only key blocking |
| high | cmd-send-keys.c | Read-only client RCE via send-keys -X copy-mode pipe without READONLY flag |
| high | cmd-attach-session.c | attach-session -c format #() expansion enables server-side command execution for read-only clients |
| medium | cmd-queue.c | after-hook commands bypass read-only ACL enforcement |
| medium | cmd-attach-session.c | attach-session -x and -d force detach or kill of other session clients |
| high | cmd-list-clients.c | Read-only client RCE via list-clients format #() expansion |
| medium | cmd-detach-client.c | Read-only client server-wide detach via detach-client -a and -aP |
| high | cmd-send-keys.c | Read-only client server-side RCE via send-keys -X -N format #() expansion without copy mode |
| medium | cmd-switch-client.c | Read-only client cross-client manipulation via switch-client -c |
| medium | cmd-detach-client.c | Read-only client session-wide detach or kill via detach-client -s |

Findings tracked in automation memory (`tmux---flagged-vulnerabilities.json`).
