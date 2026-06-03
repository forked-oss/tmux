# Application Security Review — tmux

**Scan date:** 2026-06-02 (Pacific)
**Commit:** `bfbfb6dbf392373a7f63400986ba9e07adffb6c0`
**Branch:** `cursor/application-security-review-126f`

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer tracking; follow each project's security disclosure process before public discussion.

## 1. [HIGH] Read-only tmux client can execute arbitrary shell commands on other attached clients via detach-client -E

- **Location:** `cmd-detach-client.c`
- **Impact:** Arbitrary command execution as victim user on other attachers

## 2. [MEDIUM] Client-side command injection via lock-command executed with system(3)

- **Location:** `client.c`
- **Impact:** Arbitrary shell execution on victim clients when session locks

## 3. [HIGH] Read-only ACL users can execute arbitrary tmux commands through control mode

- **Location:** `control.c`
- **Impact:** Arbitrary command execution as tmux server owner bypassing read-only ACL

## 4. [MEDIUM] Read-only attachers can poison the shared session environment inherited by later owner processes

- **Location:** `cmd-attach-session.c`
- **Impact:** Attacker-controlled paths inherited by owner-launched processes

## Remediation priorities

Address high-severity items first. Each finding should be verified on the scanned commit before patch design.
