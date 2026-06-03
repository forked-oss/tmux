# Application Security Review

Repository: **tmux**
Scanned commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
Branch: `cursor/application-security-review-6a2c`

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to detach-client -E
- **Attack path:** detach-client is CMD_READONLY; server_client_exec sends MSG_EXEC to other clients
- **Impact:** Arbitrary command execution as victim user on other attachers
- **Remediation:** Restrict detach-client -E to CMD_NORMAL.

## 2. [MEDIUM] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session lock-command
- **Controlled input:** Session option lock-command string
- **Attack path:** Victim client runs system(attacker-controlled lock-command)
- **Impact:** Arbitrary shell execution on victim clients when session locks
- **Remediation:** Execute lock-command via execve instead of system(3).

## 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Attacker:** Local user with read-only tmux server access
- **Controlled input:** Control-mode stdin lines
- **Attack path:** control_read_callback queues commands without CMD_READONLY gate
- **Impact:** Arbitrary command execution as tmux server owner
- **Remediation:** Apply CMD_READONLY checks in control mode.

## 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Attacker:** Read-only tmux user attaching to shared session
- **Controlled input:** Client identify environment variables in update-environment
- **Attack path:** read-only attach-session still calls environ_update into s->environ
- **Impact:** Poisoned environment inherited by later owner processes
- **Remediation:** Skip environ_update from read-only clients.
