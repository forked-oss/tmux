# Application Security Review Findings

**Repository:** tmux
**Commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Branch:** `cursor/application-security-review-df00`
**Scan date:** 2026-06-03 (scheduled review)

Validated medium-or-higher findings with end-to-end attack paths.

## 1. [High] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to `detach-client -E`
- **Attack path:** `detach-client` is `CMD_READONLY`; `server_client_exec` sends `MSG_EXEC` to other clients which run `execl(shell,-c,cmd)`.
- **Impact:** Arbitrary command execution as victim user on other attachers.
- **Remediation:** Remove exec-on-detach for read-only clients or require writable permission.

## 2. [Medium] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session lock-command
- **Controlled input:** Session option `lock-command` string
- **Attack path:** `server_lock_client` sends `MSG_LOCK`; victim client runs `system(attacker-controlled lock-command)`.
- **Impact:** Arbitrary shell execution on victim clients when session locks.
- **Remediation:** Execute lock command via `execve` argv array without shell interpretation.

## 3. [High] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Attacker:** Local user with read-only server access (`server-access -r`) who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to `tmux -C attach-session`
- **Attack path:** `server_acl_join` marks peer `CLIENT_READONLY`, but `control_read_callback` queues parsed commands without the `CMD_READONLY` gate; `run-shell` reaches `job_run` and `execl(shell,-c,...)`.
- **Impact:** Arbitrary command execution as tmux server owner, bypassing read-only ACL.
- **Remediation:** Enforce `CMD_READONLY` for control-mode command input before queuing.

## 4. [Medium] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user with read-only server access who can attach to a shared session
- **Controlled input:** Client identify environment variables covered by `update-environment` (e.g. `SSH_ASKPASS`, `DISPLAY`)
- **Attack path:** Read-only `attach-session` is `CMD_READONLY` but still calls `environ_update`, copying attacker variables into `s->environ` inherited by later jobs.
- **Impact:** Credential phishing, GUI/session interception, or command influence when affected tools run.
- **Remediation:** Skip `environ_update` for read-only attach paths.
