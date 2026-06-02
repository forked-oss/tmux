# Application Security Review — tmux

Scanned commit: `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`

Validated medium, high, and critical findings with end-to-end attack paths.

## 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

**Location:** `cmd-detach-client.c`

**Attacker:** Read-only tmux client attached to a shared session

**Controlled input:** Shell command passed to detach-client -E

**Attack path:** detach-client is CMD_READONLY; server_client_exec sends MSG_EXEC to other clients which run execl(shell,-c,cmd)

**Impact:** Arbitrary command execution as victim user on other attachers

## 2. [MEDIUM] Client-side command injection via lock-command executed with system(3)

**Location:** `client.c`

**Attacker:** Tmux user with write access to set session lock-command

**Controlled input:** Session option lock-command string

**Attack path:** server_lock_client sends MSG_LOCK; victim client runs system(attacker-controlled lock-command)

**Impact:** Arbitrary shell execution on victim clients when session locks

## 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

**Location:** `control.c`

**Attacker:** Local user granted read-only tmux server access

**Controlled input:** Control-mode stdin lines sent to tmux -C attach-session

**Attack path:** control_read_callback queues commands without CMD_READONLY gate; run-shell reaches execl(shell,-c,cmd)

**Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL

**Reported:** https://github.com/forked-oss/tmux/pull/3

## 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

**Location:** `cmd-attach-session.c`

**Attacker:** Local user granted read-only tmux server access

**Controlled input:** Client identify environment variables such as SSH_ASKPASS and DISPLAY

**Attack path:** MSG_IDENTIFY_ENVIRON copies attacker variables into session environ inherited by later panes and jobs

**Impact:** Attacker-controlled helper paths inherited by subsequent owner-launched processes

**Reported:** https://github.com/forked-oss/tmux/pull/3
