# Application Security Review Findings

Commit scanned: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

## 1. High: Read-only ACL users can execute arbitrary tmux commands through control mode

- Severity: High
- Primary location: `control.c`
- Attacker: A local user who has been granted read-only access to another user's tmux server through `server-access -r` and can connect to the server socket.
- Controlled input: Lines sent on stdin to a `tmux -C attach-session` control-mode client.
- Attack path: `server_acl_join()` marks the peer `CLIENT_READONLY`, and ordinary `MSG_COMMAND` requests are checked in `server_client_dispatch_command()` with `cmd_list_all_have(..., CMD_READONLY)`. Control-mode input instead reaches `control_read_callback()`, which parses each line with `cmd_parse_and_append()` and appends the resulting command without the read-only check. A read-only control client can therefore send a non-read-only command such as `run-shell`; `cmd-run-shell.c` then reaches `job_run()`, which forks and executes the attacker supplied shell command with `execl(shell, argv0, "-c", cmd, NULL)`.
- Impact: Arbitrary command execution as the tmux server owner, defeating the read-only ACL boundary.
- Validation: In an isolated tmux server, `server-access -r nobody` plus an opened socket allowed `sudo -u nobody tmux -C attach-session -t review` to send `run-shell -b "printf acl-control-bypass > /tmp/..."`; the file was created by the server-side command despite the read-only ACL.
- Remediation: Apply the same `CLIENT_READONLY` / `CMD_READONLY` validation used by `server_client_dispatch_command()` before queuing parsed control-mode commands, or route control-mode command input through the same checked dispatch path.

## 2. Medium: Read-only attachers can poison the shared session environment inherited by later owner processes

- Severity: Medium
- Primary location: `cmd-attach-session.c`
- Attacker: A local user who has been granted read-only access to another user's tmux server and can attach to a shared session.
- Controlled input: Environment variables sent during client identify, including default `update-environment` variables such as `SSH_ASKPASS`, `SSH_AUTH_SOCK`, `DISPLAY`, `KRB5CCNAME`, and `XAUTHORITY`.
- Attack path: The client sends environment entries as `MSG_IDENTIFY_ENVIRON`, which `server_client_dispatch_identify()` stores in `c->environ`. `attach-session` is marked `CMD_READONLY`, but `cmd_attach_session()` calls `environ_update(s->options, c->environ, s->environ)` unless `-E` is supplied. Future panes and jobs call `environ_for_session()`, which copies `s->environ` into the child process environment before spawning.
- Impact: A read-only user can mutate the shared session environment used by subsequent owner-launched panes or jobs. This can redirect sensitive helper paths or IPC endpoints such as `SSH_ASKPASS`, `SSH_AUTH_SOCK`, `DISPLAY`, or `XAUTHORITY`, enabling credential phishing, GUI/session interception, or command influence when the owner later runs affected tools from the tmux session.
- Validation: In an isolated tmux server, a `server-access -r nobody` control-mode attach with `SSH_ASKPASS=/tmp/attacker-askpass-proof` updated the session; a later owner-side `run-shell` inherited and printed that attacker-controlled value from the session environment.
- Remediation: Suppress `environ_update()` for `CLIENT_READONLY` attach and switch operations, or require an explicit writable-client permission before client environment values can update `s->environ`.
