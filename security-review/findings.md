# Application Security Review — tmux

**Commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
**Scanned:** 2026-06-02

## Findings

### 1. [HIGH] Read-only client can execute shell commands on other clients via `detach-client -E`

**Location:** `cmd-detach-client.c`  
**Attacker:** Read-only tmux client attached to shared session  
**Controlled input:** Shell command passed to `detach-client -E`  
**Attack path:** `detach-client` is `CMD_READONLY`; server sends `MSG_EXEC` to other clients running `execl(shell,-c,cmd)`  
**Impact:** Arbitrary command execution on other attachers

### 2. [MEDIUM] Client-side command injection via `lock-command` executed with `system(3)`

**Location:** `client.c`  
**Attacker:** Tmux user setting session `lock-command`  
**Controlled input:** Session option `lock-command` string  
**Attack path:** `server_lock_client` sends `MSG_LOCK`; victim runs `system(attacker-controlled lock-command)`  
**Impact:** Arbitrary shell execution on victim clients when session locks

### 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

**Location:** `control.c`  
**Attacker:** Local user with read-only server access using `tmux -C`  
**Controlled input:** Control-mode stdin lines  
**Attack path:** `control_read_callback` queues commands without `CMD_READONLY` gate; `run-shell` reaches `execl`  
**Impact:** Arbitrary command execution as tmux server owner

### 4. [MEDIUM] Read-only attachers can poison shared session environment

**Location:** `cmd-attach-session.c`  
**Attacker:** Read-only attacher to shared session  
**Controlled input:** Client identify env vars in `update-environment`  
**Attack path:** `environ_update` copies attacker vars into session environment inherited by later owner processes  
**Impact:** Credential phishing, GUI/session interception, command influence
