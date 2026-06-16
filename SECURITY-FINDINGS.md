# Application Security Findings

Commit scanned: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

## Active Findings

### 1. switch-client -r clears CLIENT_READONLY for ACL read-only users (High)

- **Location:** `cmd-switch-client.c`
- **Attacker:** Local user granted read-only tmux server ACL access
- **Controlled input:** `tmux switch-client -r`
- **Attack path:** `switch-client` is `CMD_READONLY` so read-only clients can dispatch it. The `-r` branch clears `CLIENT_READONLY` and `CLIENT_IGNORESIZE` flags, restoring write capability.
- **Impact:** Full read-only ACL bypass enabling write commands such as `new-window`, `kill-pane`, and `run-shell`.
- **Remediation:** Do not allow read-only clients to clear `CLIENT_READONLY`, or remove readonly toggle from `CMD_READONLY` commands.

### 2. Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E (High)

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to `detach-client -E`
- **Attack path:** `detach-client` is `CMD_READONLY`; `server_client_exec` sends `MSG_EXEC` to other clients which run `execl(shell, -c, cmd)`.
- **Impact:** Arbitrary command execution as victim user on other attachers.

### 3. Read-only ACL users can execute arbitrary tmux commands through control mode (High)

- **Location:** `control.c`
- **Attacker:** Local user granted read-only tmux server access who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to `tmux -C attach-session`
- **Attack path:** `control_read_callback` parses and queues stdin commands without the `CMD_READONLY` gate; `run-shell` reaches `job_run` and `execl(shell, -c, attacker_command)`.
- **Impact:** Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary.

### 4. Read-only client ACL bypass via send-keys -c targeting a writable client (High)

- **Location:** `cmd-send-keys.c`
- **Attacker:** Local user granted read-only tmux server access via `server-access -r`
- **Controlled input:** `-c writable_client` and `-t pane` arguments plus injected keystrokes
- **Attack path:** `send-keys` is `CMD_READONLY` but `cmd_send_keys_exec` checks `CLIENT_READONLY` only on target client selected by `-c`, not issuer.
- **Impact:** Full read-only ACL bypass enabling arbitrary shell command execution in co-attached sessions.

### 5. remain-on-exit=key pane destruction bypasses read-only key blocking (Medium)

- **Location:** `server-client.c`
- **Attacker:** Read-only ACL client attached to a session
- **Controlled input:** Any keypress on a dead pane with `remain-on-exit=key`
- **Attack path:** `server_client_handle_key` processes remain-on-exit handler and calls `server_destroy_pane` before the `CLIENT_READONLY` guard.
- **Impact:** Read-only observer can destroy panes in shared sessions.
- **Remediation:** Check `CLIENT_READONLY` before processing remain-on-exit key handling.

### 6. Client-side command injection via lock-command executed with system(3) (Medium)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session lock-command
- **Controlled input:** Session option `lock-command` string
- **Attack path:** `server_lock_client` sends `MSG_LOCK`; victim client runs `system(attacker-controlled lock-command)`.
- **Impact:** Arbitrary shell execution on victim clients when session locks.

### 7. Read-only attachers can poison the shared session environment inherited by later owner processes (Medium)

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user granted read-only tmux server access who can attach to a shared session
- **Controlled input:** Client identify environment variables covered by `update-environment`
- **Attack path:** `MSG_IDENTIFY_ENVIRON` stores attacker variables; read-only `attach-session` still calls `environ_update` copying them into session environment inherited by later jobs.
- **Impact:** Credential phishing, GUI/session interception, or command influence when affected tools run.
