# Application Security Review — tmux

**Scanned commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`  
**Review date:** 2026-06-02 (scheduled cron)  
**Branch:** `cursor/application-security-review-1987`

## Summary

This review documents **4** validated finding(s) at medium severity or above.

## 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other clients via detach-client -E

**Location:** `cmd-detach-client.c`

**Attacker:** Read-only tmux client on shared session

**Controlled input:** Shell command to detach-client -E

**Attack path:** detach-client is CMD_READONLY; server_client_exec runs execl on other clients

**Impact:** Command execution on other attachers


## 2. [MEDIUM] Client-side command injection via lock-command executed with system(3)

**Location:** `client.c`

**Attacker:** Tmux user setting lock-command

**Controlled input:** lock-command option string

**Attack path:** server_lock_client runs system on victims

**Impact:** Shell execution when session locks


## 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

**Location:** `control.c`

**Attacker:** Read-only ACL user on server socket

**Controlled input:** Control-mode stdin commands

**Attack path:** control_read_callback queues commands without CMD_READONLY gate

**Impact:** Arbitrary command execution as server owner


## 4. [MEDIUM] Read-only attachers can poison shared session environment

**Location:** `cmd-attach-session.c`

**Attacker:** Read-only attacher

**Controlled input:** Client identify environment variables in update-environment

**Attack path:** environ_update copies attacker vars into session environ

**Impact:** Credential phishing and command influence

