# Application Security Review — tmux

**Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Review date:** 2026-06-17 (PST)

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
- **Attacker:** Local user granted read-only tmux server access with server-access -r who can connect to the server socket
- **Controlled input:** Control-mode stdin lines sent to tmux -C attach-session
- **Attack path:** server_acl_join marks the peer CLIENT_READONLY, but control_read_callback parses and queues stdin commands with cmd_parse_and_append without the server_client_dispatch_command CMD_READONLY gate; run-shell then reaches job_run and execl(shell, -c, attacker_command)
- **Impact:** Arbitrary command execution as the tmux server owner, bypassing the read-only ACL boundary

## 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Attacker:** Local user granted read-only tmux server access who can attach to a shared session
- **Controlled input:** Client identify environment variables covered by update-environment, such as SSH_ASKPASS, SSH_AUTH_SOCK, DISPLAY, KRB5CCNAME, and XAUTHORITY
- **Attack path:** MSG_IDENTIFY_ENVIRON stores attacker variables in c->environ; read-only attach-session is CMD_READONLY but still calls environ_update to copy them into s->environ; later panes and jobs use environ_for_session and inherit the poisoned session environment
- **Impact:** Attacker-controlled helper paths or IPC endpoints are inherited by subsequent owner-launched tmux processes, enabling credential phishing, GUI/session interception, or command influence when affected tools run

## 5. [HIGH] Read-only client ACL bypass via send-keys -c targeting a writable client

- **Location:** `cmd-send-keys.c`
- **Attacker:** Local user granted read-only tmux server access via server-access -r
- **Controlled input:** -c writable_client and -t pane arguments plus injected keystrokes
- **Attack path:** send-keys is CMD_READONLY so issuing read-only client passes dispatch but cmd_send_keys_exec checks CLIENT_READONLY only on target client selected by -c not issuer
- **Impact:** Full read-only ACL bypass enabling arbitrary shell command execution in co-attached sessions

## 6. [HIGH] switch-client -r clears CLIENT_READONLY for ACL read-only users

- **Location:** `cmd-switch-client.c`
- **Attacker:** Local user granted read-only tmux server ACL access
- **Controlled input:** tmux switch-client -r
- **Attack path:** switch-client is CMD_READONLY; the -r branch clears CLIENT_READONLY and CLIENT_IGNORESIZE restoring write capability
- **Impact:** Full read-only ACL bypass enabling write commands such as new-window kill-pane and run-shell

## 7. [MEDIUM] remain-on-exit=key pane destruction bypasses read-only key blocking

- **Location:** `server-client.c`
- **Attacker:** Read-only ACL client attached to a session
- **Controlled input:** Any keypress on a dead pane with remain-on-exit=key
- **Attack path:** server_client_handle_key processes remain-on-exit handler and calls server_destroy_pane before the CLIENT_READONLY guard
- **Impact:** Read-only observer can destroy panes in shared sessions

## 8. [HIGH] Read-only client RCE via send-keys -X copy-mode pipe without READONLY flag *(new this scan)*

- **Location:** `cmd-send-keys.c`
- **Attacker:** Local user with read-only tmux server ACL attached to a shared session
- **Controlled input:** send-keys -X -t victim_pane pipe attacker_command after copy-mode on victim pane
- **Attack path:** send-keys is CMD_READONLY but -X skips issuer readonly check; copy-mode pipe has flags 0 not WINDOW_COPY_CMD_FLAG_READONLY; window_copy_pipe calls job_run with attacker shell command
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL via distinct path from send-keys -c or switch-client -r
