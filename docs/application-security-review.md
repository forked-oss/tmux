# Application Security Review — tmux

**Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [HIGH] Read-only client can execute shell on other clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client
- **Controlled input:** detach-client -E command
- **Attack path:** CMD_READONLY but MSG_EXEC runs execl on other clients
- **Impact:** Arbitrary command execution

## [MEDIUM] Client-side command injection via lock-command system(3)

- **Location:** `client.c`
- **Attacker:** User with lock-command write access
- **Controlled input:** lock-command session option
- **Attack path:** system(attacker lock-command) on lock
- **Impact:** Shell execution on victim clients

## [HIGH] Read-only ACL users execute arbitrary commands via control mode

- **Location:** `control.c`
- **Attacker:** Read-only ACL user
- **Controlled input:** Control-mode stdin commands
- **Attack path:** control_read_callback bypasses CMD_READONLY gate
- **Impact:** Command execution as server owner

## [MEDIUM] Read-only attachers poison shared session environment

- **Location:** `cmd-attach-session.c`
- **Attacker:** Read-only attacher
- **Controlled input:** SSH_ASKPASS and similar env vars
- **Attack path:** environ_update copies attacker vars to session environ
- **Impact:** Inherited credential phishing paths
