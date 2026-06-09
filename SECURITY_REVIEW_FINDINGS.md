# Application Security Review Findings

Scanned commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

## High: Read-only ACL bypass via control mode

- **Location:** `control.c`
- **Attacker:** Local user with read-only tmux server access (`server-access -r`) who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to `tmux -C attach-session`
- **Attack path:** `server_acl_join` marks the peer `CLIENT_READONLY`, but `control_read_callback` parses and queues stdin commands with `cmd_parse_and_append` without the `server_client_dispatch_command` `CMD_READONLY` gate; `run-shell` then reaches `job_run` and `execl(shell, -c, attacker_command)`
- **Impact:** Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary
- **Remediation:** Enforce the existing `CLIENT_READONLY` / `CMD_READONLY` gate for control-mode command input before queuing parsed commands

## High: Read-only ACL bypass via switch-client -r

- **Location:** `cmd-switch-client.c`
- **Attacker:** Local user with read-only server ACL (`server-access -r`)
- **Controlled input:** `switch-client -r` (optionally `-c <victim-client>`)
- **Attack path:** Attacker connects and is marked `CLIENT_READONLY`; `switch-client` is `CMD_READONLY` so dispatch accepts it; the `-r` handler clears `CLIENT_READONLY` on the target client with no ACL re-check; subsequent non-`CMD_READONLY` commands are accepted
- **Impact:** Full write access to the shared tmux server (create/kill sessions, `set-option`, `run-shell`, etc.); cross-client variant grants write access to another user's connection
- **Remediation:** Reject `switch-client -r` from read-only clients, or re-validate ACL write permission before clearing `CLIENT_READONLY`

## High: Read-only clients can inject keystrokes into panes via send-keys

- **Location:** `cmd-send-keys.c`
- **Attacker:** Local user with read-only server ACL
- **Controlled input:** `send-keys -t <pane> <keys...>` (optionally `-c <non-readonly-client>` for key-binding proxy)
- **Attack path:** `send-keys` is `CMD_READONLY` so read-only clients may invoke it; the read-only check only inspects the optional `-c` target client, not the issuing client; keys are delivered to the pane PTY via `window_pane_key` → `input_key_pane`
- **Impact:** Arbitrary keystroke injection into any reachable pane, including shell command execution in victim processes
- **Remediation:** Reject `send-keys` from `CLIENT_READONLY` clients, or require writable ACL for pane key injection

## High: Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to `detach-client -E`
- **Attack path:** `detach-client` is `CMD_READONLY`; `server_client_exec` sends `MSG_EXEC` to other clients which run `execl(shell, -c, cmd)`
- **Impact:** Arbitrary command execution as the victim user on other attachers
- **Remediation:** Restrict `-E` to writable clients or remove remote exec from read-only command set

## Medium: Read-only attachers can poison the shared session environment

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user granted read-only tmux server access who can attach to a shared session
- **Controlled input:** Client identify environment variables covered by `update-environment`, such as `SSH_ASKPASS`, `SSH_AUTH_SOCK`, `DISPLAY`, `KRB5CCNAME`, and `XAUTHORITY`
- **Attack path:** `MSG_IDENTIFY_ENVIRON` stores attacker variables in `c->environ`; read-only `attach-session` is `CMD_READONLY` but still calls `environ_update` to copy them into `s->environ`; later panes and jobs use `environ_for_session` and inherit the poisoned session environment
- **Impact:** Attacker-controlled helper paths or IPC endpoints are inherited by subsequent owner-launched tmux processes, enabling credential phishing, GUI/session interception, or command influence
- **Remediation:** Prevent read-only attach paths from updating shared session environment, or require writable-client permission for `environ_update()`

## Medium: Read-only session working-directory tampering via attach-session -c

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user with read-only server ACL
- **Controlled input:** `attach-session -r -t <session> -c <path-or-format>`
- **Attack path:** `-c` value is format-expanded and written directly to `s->cwd` without validation against ACL write intent; command is `CMD_READONLY`; future spawns, `run-shell`, and `file_get_path` resolution for that session use the attacker-controlled cwd
- **Impact:** Session integrity compromise — influences where new processes start and how relative file paths resolve for session operations
- **Remediation:** Require writable ACL to modify session `cwd`, or ignore `-c` from read-only attachers

## Medium: Read-only session disruption via attach-session -d/-x

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user with read-only server ACL
- **Controlled input:** `attach-session -r -d -t <session>` or `attach-session -r -x -t <session>`
- **Attack path:** Attacker attaches read-only to a shared session with `-d` (detach others) or `-x` (detach-kill); loop detaches every other client on that session; command is permitted because `attach-session` is `CMD_READONLY`
- **Impact:** Denial of service — forcibly disconnects other legitimate users from the session
- **Remediation:** Reject `-d`/`-x` from read-only clients

## Medium: Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Attacker:** Tmux user with write access to set session `lock-command`
- **Controlled input:** Session option `lock-command` string
- **Attack path:** `server_lock_client` sends `MSG_LOCK`; victim client runs `system(attacker-controlled lock-command)`
- **Impact:** Arbitrary shell execution on victim clients when the session locks
- **Remediation:** Execute lock commands without a shell, or restrict `lock-command` to server owner
