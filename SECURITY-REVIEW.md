# Application Security Review

**Branch:** `cursor/application-security-review-8f44`  
**Commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
**Reviewed:** 2026-06-01

## Findings

### [HIGH] Read-only client can execute shell commands on other clients via `detach-client -E`

| Field | Detail |
|-------|--------|
| **Location** | `cmd-detach-client.c` |
| **Attacker** | Any client attached with `CLIENT_READONLY` (e.g. `attach-session -r`) who can send tmux commands |
| **Controlled input** | Shell command passed to `detach-client -E` |
| **Attack path** | Read-only client runs `tmux detach-client -a -E '<command>'`. `detach-client` is flagged `CMD_READONLY`, so the server accepts it. `server_client_exec()` sends `MSG_EXEC` to other clients, which run `execl(shell, "-c", cmd)` locally. |
| **Impact** | Arbitrary command execution as the victim user on their host; breaks the read-only trust model for shared sessions. |
| **Remediation** | Remove `-E` from `detach-client` or drop `CMD_READONLY` from it; require non-readonly capability for `MSG_EXEC`; never allow bulk `-a` exec from readonly clients. |

### [MEDIUM] Client-side command injection via `lock-command` and `system(3)`

| Field | Detail |
|-------|--------|
| **Location** | `client.c` |
| **Attacker** | Tmux user with write access to a session (can set `lock-command`) |
| **Controlled input** | Session option `lock-command` (no shell quoting before `system()`) |
| **Attack path** | Attacker sets `lock-command` to a payload with shell metacharacters. When the session locks, the victim client runs `system(data)`. |
| **Impact** | Arbitrary shell execution on victim clients when the session locks. |
| **Remediation** | Replace `system(3)` with `exec` of a fixed locker binary and argv; restrict `lock-command` to server-owner global config. |
