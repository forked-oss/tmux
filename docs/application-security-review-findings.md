# Application Security Review Findings

**Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Review date:** 2026-06-01 (scheduled automation)

Validated medium, high, and critical issues with end-to-end attack paths.

## Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Severity:** high
- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only attached client
- **Controlled input:** detach-client -E command
- **Attack path:** MSG_EXEC on other clients
- **Impact:** RCE on victim clients

## Client-side command injection via lock-command executed with system(3)

- **Severity:** medium
- **Location:** `client.c`
- **Attacker:** User with lock-command write access
- **Controlled input:** Session lock-command option
- **Attack path:** system(attacker cmd) on lock
- **Impact:** RCE when session locks

