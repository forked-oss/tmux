# Application Security Review — tmux

**Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Review date:** 2026-06-12 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to detach-client -E
- **Attack path:** detach-client is CMD_READONLY; server_client_exec sends MSG_EXEC to other clients which run execl(shell,-c,cmd)
- **Impact:** Arbitrary command execution as victim user on other attachers

## 2. [MEDIUM] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session lock-command
- **Controlled input:** Session option lock-command string
- **Attack path:** server_lock_client sends MSG_LOCK; victim client runs system(attacker-controlled lock-command)
- **Impact:** Arbitrary shell execution on victim clients when session locks

## 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Attacker:** Local user granted read-only tmux server access via server-access -r
- **Controlled input:** Control-mode stdin lines sent to tmux -C attach-session
- **Attack path:** server_acl_join marks CLIENT_READONLY but control_read_callback queues commands without CMD_READONLY gate; run-shell reaches job_run and execl
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL

## 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user granted read-only tmux server access
- **Controlled input:** Client identify environment variables covered by update-environment
- **Attack path:** MSG_IDENTIFY_ENVIRON stores attacker variables; read-only attach-session still calls environ_update copying them into session environ inherited by later jobs
- **Impact:** Attacker-controlled helper paths inherited by subsequent owner-launched processes enabling credential phishing or command influence
