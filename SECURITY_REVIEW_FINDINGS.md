# Application Security Review Findings

Scanned commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

## High: Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

**Location:** `cmd-detach-client.c`

**Attacker:** Read-only tmux client attached to a shared session

**Controlled input:** Shell command passed to detach-client -E

**Attack path:** detach-client is CMD_READONLY; server_client_exec sends MSG_EXEC to other clients which run execl(shell,-c,cmd)

**Impact:** Arbitrary command execution as victim user on other attachers

**Remediation:** Restrict MSG_EXEC to clients with write permission or disallow -E from read-only clients.

## Medium: Client-side command injection via lock-command executed with system(3)

**Location:** `client.c`

**Attacker:** Tmux user with write access to set session lock-command

**Controlled input:** Session option lock-command string

**Attack path:** server_lock_client sends MSG_LOCK; victim client runs system(attacker-controlled lock-command)

**Impact:** Arbitrary shell execution on victim clients when session locks

**Remediation:** Execute lock commands without shell interpretation.

## High: Read-only ACL users can execute arbitrary tmux commands through control mode

**Location:** `control.c`

**Attacker:** Local user granted read-only tmux server access with server-access -r

**Controlled input:** Control-mode stdin lines sent to tmux -C attach-session

**Attack path:** control_read_callback queues stdin commands without CMD_READONLY gate; run-shell reaches job_run and execl

**Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL

**Remediation:** Enforce CMD_READONLY gate for control-mode command input.

## Medium: Read-only attachers can poison the shared session environment inherited by later owner processes

**Location:** `cmd-attach-session.c`

**Attacker:** Local user granted read-only tmux server access on a shared session

**Controlled input:** Client identify environment variables such as SSH_ASKPASS, DISPLAY, XAUTHORITY

**Attack path:** Read-only attach-session calls environ_update copying attacker variables into s->environ inherited by later jobs

**Impact:** Credential phishing, GUI/session-detail, or command influence on owner-launched processes

**Remediation:** Prevent read-only attach paths from updating shared session environment.
