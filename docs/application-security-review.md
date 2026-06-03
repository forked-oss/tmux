# Application Security Review

Commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
Branch: `cursor/application-security-review-116d`

## Findings

### 1. [High] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to `detach-client -E`
- **Attack path:** `detach-client` is `CMD_READONLY`; `server_client_exec` sends `MSG_EXEC` to other clients which run `execl(shell, "-c", cmd)`.
- **Impact:** Arbitrary command execution as the victim user on other attachers.
- **Remediation:** Disallow `-E` for read-only clients or run exec only on the issuing client.

### 2. [Medium] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session `lock-command`
- **Controlled input:** Session option `lock-command` string
- **Attack path:** `server_lock_client` sends `MSG_LOCK`; victim client runs `system(attacker-controlled lock-command)`.
- **Impact:** Arbitrary shell execution on victim clients when the session locks.
- **Remediation:** Execute lock commands without a shell or restrict who may set `lock-command`.

### 3. [High] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Attacker:** Local user with read-only server access (`server-access -r`) who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to `tmux -C attach-session`
- **Attack path:** `server_acl_join` marks the peer `CLIENT_READONLY`, but `control_read_callback` parses and queues stdin commands without the `CMD_READONLY` gate; `run-shell` reaches `job_run` and `execl(shell, "-c", attacker_command)`.
- **Impact:** Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary.
- **Remediation:** Enforce `CMD_READONLY` restrictions in control-mode command dispatch.

### 4. [Medium] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user with read-only server access attaching to a shared session
- **Controlled input:** Client identify environment variables covered by `update-environment` (e.g. `SSH_ASKPASS`, `DISPLAY`, `XAUTHORITY`)
- **Attack path:** `MSG_IDENTIFY_ENVIRON` stores attacker variables in `c->environ`; read-only `attach-session` still calls `environ_update` to copy them into `s->environ`; later panes inherit the poisoned session environment.
- **Impact:** Attacker-controlled helper paths or IPC endpoints inherited by subsequent owner-launched processes.
- **Remediation:** Block `environ_update` from read-only clients or filter sensitive variables.
