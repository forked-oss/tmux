# Application Security Review

Commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
Branch: `cursor/application-security-review-7b43`

## Findings

### 1. [High] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client on shared session
- **Controlled input:** Shell command to detach-client -E
- **Attack path:** CMD_READONLY detach-client sends MSG_EXEC to other clients
- **Impact:** Command execution on other attachers
- **Remediation:** Disallow -E for read-only clients

### 2. [Medium] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** User who can set session lock-command
- **Controlled input:** lock-command session option
- **Attack path:** MSG_LOCK runs system(attacker-controlled lock-command)
- **Impact:** Shell execution when session locks
- **Remediation:** Avoid shell for lock-command

### 3. [High] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Attacker:** Local user with read-only server-access
- **Controlled input:** Control-mode stdin lines
- **Attack path:** control_read_callback queues commands without CMD_READONLY gate
- **Impact:** Command execution as server owner
- **Remediation:** Enforce CMD_READONLY in control mode

### 4. [Medium] Read-only attachers can poison shared session environment

- **Location:** `cmd-attach-session.c`
- **Attacker:** Read-only attacher to shared session
- **Controlled input:** Identify env vars in update-environment
- **Attack path:** environ_update copies attacker vars into s->environ
- **Impact:** Inherited poisoned env in later jobs
- **Remediation:** Block environ_update from read-only clients
