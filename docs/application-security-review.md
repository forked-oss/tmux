# Application Security Review

Automated security findings for **tmux**.

- **Generated:** 2026-06-27 02:03 UTC
- **Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
- **Active findings:** 16

## Summary

| Severity | Count |
|----------|------:|
| high | 8 |
| medium | 8 |

## Findings

### 1. Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Severity:** high
- **Status:** active
- **Location:** cmd-detach-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-05-31T19:30:00-07:00
- **Attacker:** Read-only tmux client attached to a shared session
- **Controlled input:** Shell command passed to detach-client -E
- **Attack path:** detach-client is CMD_READONLY; server_client_exec sends MSG_EXEC to other clients which run execl(shell,-c,cmd)
- **Impact:** Arbitrary command execution as victim user on other attachers

### 2. Client-side command injection via lock-command executed with system(3)

- **Severity:** medium
- **Status:** active
- **Location:** client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-05-31T19:30:00-07:00
- **Attacker:** Tmux user with write access to set session lock-command
- **Controlled input:** Session option lock-command string
- **Attack path:** server_lock_client sends MSG_LOCK; victim client runs system(attacker-controlled lock-command)
- **Impact:** Arbitrary shell execution on victim clients when session locks

### 3. Read-only ACL users can execute arbitrary tmux commands through control mode

- **Severity:** high
- **Status:** active
- **Location:** control.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-01T21:10:44-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/3
- **Attacker:** Local user granted read-only tmux server access with server-access -r who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to tmux -C attach-session
- **Attack path:** server_acl_join marks the peer CLIENT_READONLY, but control_read_callback parses and queues stdin commands with cmd_parse_and_append without the server_client_dispatch_command CMD_READONLY gate; run-shell then reaches job_run and execl(shell, -c, attacker_command)
- **Impact:** Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary

### 4. Read-only attachers can poison the shared session environment inherited by later owner processes

- **Severity:** medium
- **Status:** active
- **Location:** cmd-attach-session.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-01T21:10:44-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/3
- **Attacker:** Local user granted read-only tmux server access who can attach to a shared session
- **Controlled input:** Client identify environment variables covered by update-environment, such as SSH_ASKPASS, SSH_AUTH_SOCK, DISPLAY, KRB5CCNAME, and XAUTHORITY
- **Attack path:** MSG_IDENTIFY_ENVIRON stores attacker variables in c->environ; read-only attach-session is CMD_READONLY but still calls environ_update to copy them into s->environ; later panes and jobs use environ_for_session and inherit the poisoned session environment
- **Impact:** Attacker-controlled helper paths or IPC endpoints are inherited by subsequent owner-launched tmux processes, enabling credential phishing, GUI/session interception, or command influence when affected tools run

### 5. Read-only client ACL bypass via send-keys -c targeting a writable client

- **Severity:** high
- **Status:** active
- **Location:** cmd-send-keys.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-13T19:25:43-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/29
- **Attacker:** Local user granted read-only tmux server access via server-access -r
- **Controlled input:** -c writable_client and -t pane arguments plus injected keystrokes
- **Attack path:** send-keys is CMD_READONLY so issuing read-only client passes dispatch but cmd_send_keys_exec checks CLIENT_READONLY only on target client selected by -c not issuer
- **Impact:** Full read-only ACL bypass enabling arbitrary shell command execution in co-attached sessions

### 6. switch-client -r clears CLIENT_READONLY for ACL read-only users

- **Severity:** high
- **Status:** active
- **Location:** cmd-switch-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-15T19:34:51-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/31
- **Attacker:** Local user granted read-only tmux server ACL access
- **Controlled input:** tmux switch-client -r
- **Attack path:** switch-client is CMD_READONLY; the -r branch clears CLIENT_READONLY and CLIENT_IGNORESIZE restoring write capability
- **Impact:** Full read-only ACL bypass enabling write commands such as new-window kill-pane and run-shell

### 7. remain-on-exit=key pane destruction bypasses read-only key blocking

- **Severity:** medium
- **Status:** active
- **Location:** server-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-15T19:34:51-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/31
- **Attacker:** Read-only ACL client attached to a session
- **Controlled input:** Any keypress on a dead pane with remain-on-exit=key
- **Attack path:** server_client_handle_key processes remain-on-exit handler and calls server_destroy_pane before the CLIENT_READONLY guard
- **Impact:** Read-only observer can destroy panes in shared sessions

### 8. Read-only client RCE via send-keys -X copy-mode pipe without READONLY flag

- **Severity:** high
- **Status:** active
- **Location:** cmd-send-keys.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-17T19:00:33-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/33
- **Attacker:** Local user with read-only tmux server ACL attached to a shared session
- **Controlled input:** send-keys -X -t victim_pane pipe attacker_command after copy-mode on victim pane
- **Attack path:** send-keys is CMD_READONLY but -X skips issuer readonly check; copy-mode pipe has flags 0 not WINDOW_COPY_CMD_FLAG_READONLY; window_copy_pipe calls job_run with attacker shell command
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL via distinct path from send-keys -c or switch-client -r

### 9. attach-session -c format #() expansion enables server-side command execution for read-only clients

- **Severity:** high
- **Status:** active
- **Location:** cmd-attach-session.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/35
- **Attacker:** Local user with read-only tmux server ACL attached to a shared session
- **Controlled input:** -c working-directory argument containing #(shell_command) format expansion
- **Attack path:** attach-session is CMD_READONLY; format_single expands #() via format_job_get to job_run executing attacker shell command in tmux server process context
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL boundary

### 10. after-hook commands bypass read-only ACL enforcement

- **Severity:** medium
- **Status:** active
- **Location:** cmd-queue.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/35
- **Attacker:** Read-only ACL client on a session with configured after-hooks
- **Controlled input:** CMD_READONLY commands with CMD_AFTERHOOK such as copy-mode or send-keys that trigger after-* hooks
- **Attack path:** cmdq_insert_hook queues hook command lists without CLIENT_READONLY or CMD_READONLY checks after readonly client commands succeed
- **Impact:** Read-only client can trigger session-configured write operations and run-shell hooks

### 11. attach-session -x and -d force detach or kill of other session clients

- **Severity:** medium
- **Status:** active
- **Location:** cmd-attach-session.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-19T19:05:00-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/35
- **Attacker:** Read-only ACL client attaching to a shared session
- **Controlled input:** -x detach-kill or -d detach flags with target session
- **Attack path:** attach-session is CMD_READONLY; -x/-d iterates all clients on target session and calls server_client_detach with MSG_DETACHKILL sending SIGHUP to victim shells
- **Impact:** Denial of service against co-attached users by killing their shells

### 12. Read-only client RCE via list-clients format #() expansion

- **Severity:** high
- **Status:** active
- **Location:** cmd-list-clients.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-24T19:30:00-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/38
- **Attacker:** Local user with read-only tmux server ACL
- **Controlled input:** -F format string or default LIST_CLIENTS_TEMPLATE containing #(shell_command) expansion
- **Attack path:** list-clients is CMD_READONLY; format_expand processes #() via format_job_get executing shell commands in tmux server process during client listing
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL

### 13. Read-only client server-wide detach via detach-client -a and -aP

- **Severity:** medium
- **Status:** active
- **Location:** cmd-detach-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-24T19:30:00-07:00
- **Reported:** https://github.com/forked-oss/tmux/pull/38
- **Attacker:** Local user with read-only tmux server ACL attached to a shared session
- **Controlled input:** detach-client -a or detach-client -aP targeting the shared session
- **Attack path:** detach-client is CMD_READONLY; -a iterates all clients on the session except issuer and calls server_client_detach with MSG_DETACH or MSG_DETACHKILL without checking issuer CLIENT_READONLY
- **Impact:** Denial of service against all co-attached users by detaching or SIGHUP-killing their shells

### 14. Read-only client server-side RCE via send-keys -X -N format #() expansion without copy mode

- **Severity:** high
- **Status:** active
- **Location:** cmd-send-keys.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-25T19:00:36-07:00
- **Attacker:** Local user with read-only tmux server ACL attached to a shared session
- **Controlled input:** send-keys -X -N argument containing #(shell_command) format expansion
- **Attack path:** send-keys is CMD_READONLY and -X skips issuer readonly check; args_strtonum_and_expand for -N calls format_single_from_target before copy-mode validation so #() runs via format_job_get and job_run even when pane is not in copy mode
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL without requiring copy-mode pipe

### 15. Read-only client cross-client manipulation via switch-client -c

- **Severity:** medium
- **Status:** active
- **Location:** cmd-switch-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-25T19:00:36-07:00
- **Attacker:** Local user with read-only tmux server ACL
- **Controlled input:** -c target-client with session, key-table, or readonly flags
- **Attack path:** switch-client is CMD_READONLY with CMD_CLIENT_CFLAG; cmd_find_client resolves any client without ACL ownership check; attacker can hijack victim session, toggle CLIENT_READONLY on write clients, or replace key tables
- **Impact:** Unauthorized modification of other users tmux client state including session hijacking and forced readonly downgrade

### 16. Read-only client session-wide detach or kill via detach-client -s

- **Severity:** medium
- **Status:** active
- **Location:** cmd-detach-client.c
- **Commit:** bfbfb6dbf392373a7f63400986ba9e07adffb6c0
- **Detected (PST):** 2026-06-25T19:00:36-07:00
- **Attacker:** Local user with read-only tmux server ACL who can name a target session
- **Controlled input:** detach-client -s target-session with optional -P kill or -E shell command
- **Attack path:** detach-client is CMD_READONLY; -s iterates all clients on named session and calls server_client_detach or server_client_exec without checking issuer CLIENT_READONLY
- **Impact:** Session-wide denial of service detaching or SIGHUP-killing all collaborators; with -E enables mass client-side command execution on the session
