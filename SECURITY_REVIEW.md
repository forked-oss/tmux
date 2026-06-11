# Application Security Review

**Commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
**Scan date:** 2026-06-10 (PST)

## Findings

### 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

**Location:** `cmd-detach-client.c`

| Field | Detail |
|-------|--------|
| Attacker | Read-only tmux client attached to a shared session |
| Controlled input | Shell command passed to `detach-client -E` |
| Attack path | `detach-client` is `CMD_READONLY`; `server_client_exec` sends `MSG_EXEC` to other clients which run `execl(shell,-c,cmd)` |
| Impact | Arbitrary command execution as victim user on other attachers |

**Remediation:** Restrict `-E` to clients with write permission or remove remote exec from read-only commands.

---

### 2. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

**Location:** `control.c`

| Field | Detail |
|-------|--------|
| Attacker | Local user granted read-only tmux server access (`server-access -r`) who can connect to the server socket |
| Controlled input | Control-mode stdin lines sent to `tmux -C attach-session` |
| Attack path | `server_acl_join` marks the peer `CLIENT_READONLY`, but `control_read_callback` parses and queues stdin commands with `cmd_parse_and_append` without the `server_client_dispatch_command` `CMD_READONLY` gate; `run-shell` then reaches `job_run` and `execl(shell, -c, attacker_command)` |
| Impact | Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary |

**Remediation:** Enforce `CMD_READONLY` checks in the control-mode command dispatch path.

---

### 3. [MEDIUM] Client-side command injection via lock-command executed with system(3)

**Location:** `client.c`

| Field | Detail |
|-------|--------|
| Attacker | Tmux user with write access to set session `lock-command` |
| Controlled input | Session option `lock-command` string |
| Attack path | `server_lock_client` sends `MSG_LOCK`; victim client runs `system(attacker-controlled lock-command)` |
| Impact | Arbitrary shell execution on victim clients when session locks |

**Remediation:** Use `execve` with argument vector instead of `system(3)` for lock commands.

---

### 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

**Location:** `cmd-attach-session.c`

| Field | Detail |
|-------|--------|
| Attacker | Local user granted read-only tmux server access who can attach to a shared session |
| Controlled input | Client identify environment variables covered by `update-environment`, such as `SSH_ASKPASS`, `SSH_AUTH_SOCK`, `DISPLAY`, `KRB5CCNAME`, and `XAUTHORITY` |
| Attack path | `MSG_IDENTIFY_ENVIRON` stores attacker variables in `c->environ`; read-only `attach-session` is `CMD_READONLY` but still calls `environ_update` to copy them into `s->environ`; later panes and jobs use `environ_for_session` and inherit the poisoned session environment |
| Impact | Attacker-controlled helper paths or IPC endpoints are inherited by subsequent owner-launched tmux processes |

**Remediation:** Block `environ_update` from read-only clients for security-sensitive variables.
