# Security Review — 2026-07-01

Commit scanned: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

**Findings:** 16 (no new findings in this scan)

## All tracked findings

- **High:** Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E
- **High:** Client-side command injection via lock-command executed with system(3)
- **High:** Read-only ACL users can execute arbitrary tmux commands through control mode
- **Medium:** Read-only attachers can poison the shared session environment inherited by later owner processes
- **High:** Read-only client ACL bypass via send-keys -c targeting a writable client
- **Medium:** switch-client -r clears CLIENT_READONLY for ACL read-only users
- **Medium:** remain-on-exit=key pane destruction bypasses read-only key blocking
- **High:** Read-only client RCE via send-keys -X copy-mode pipe without READONLY flag
- **High:** attach-session -c format #() expansion enables server-side command execution for read-only clients
- **High:** after-hook commands bypass read-only ACL enforcement
- **High:** attach-session -x and -d force detach or kill of other session clients
- **High:** Read-only client RCE via list-clients format #() expansion
- **Medium:** Read-only client server-wide detach via detach-client -a and -aP
- **High:** Read-only client server-side RCE via send-keys -X -N format #() expansion without copy mode
- **Medium:** Read-only client cross-client manipulation via switch-client -c
- **Medium:** Read-only client session-wide detach or kill via detach-client -s
