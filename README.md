# cr-sandbox-fastcopy

Interactive helper for **Dell PowerProtect Cyber Recovery (CR)** and **PowerProtect DD (Data Domain)**. It creates a recovery sandbox from a CR copy, without mounting it, then fastcopies the sandbox into an MTree on the vault DD. That MTree has the same name as the **source MTree of the policy's replication context**.

Typical use: you need to present data from a protected copy under its original production MTree name, for example to re-attach it to a backup application inside the vault.

## Workflow

```
            Cyber Recovery (REST API)                         Data Domain in vault (SSH CLI)
 ┌──────────────────────────────────────────┐        ┌──────────────────────────────────────────────┐
 │ 1. select policy → copy → application    │        │                                              │
 │ 2. copy.storage.mgmtddReplCtxName ───────┼──────► │ replication show config <ctx>                │
 │    (mtree://vault-dd/data/col1/<repl>)   │        │   → source mtree://prod-dd/data/col1/<NAME>  │
 │                                          │        │   → target = /data/col1/<NAME>               │
 │                                          │        │   (missing → ask to create, exists → ask to  │
 │                                          │        │    overwrite)                                │
 │ 3. summary + one confirmation            │        │                                              │
 │ 4. POST /cr/v8/actions/createsandbox     │        │                                              │
 │    (no mount), wait for the job          │        │ detect new sandbox MTree                     │
 │                                          │        │ [mtree create /data/col1/<NAME>]             │
 │                                          │        │ filesys fastcopy force|update                │
 │                                          │        │   source <sandbox> destination <NAME>        │
 └──────────────────────────────────────────┘        └──────────────────────────────────────────────┘
                     5. "Create another sandbox?" → next run reuses the same credentials
```

## Example session

```
$ ./cr_sandbox_fastcopy.py
Cyber Recovery : 10.0.0.25
Data Domain    : 10.0.0.21

CR user: jdoe
CR password for jdoe@10.0.0.25:
  CR  jdoe@10.0.0.25: OK
DD user: jdoe
DD password for jdoe (empty = SSH key):
  DD  jdoe@10.0.0.21: OK

#  Policy   Type      State  ID
...
Select policy [1-3, q=quit]: 1
Select copy [1-2, q=quit]: 1
Application: IndexEngines

/data/col1/app01 already exists. Overwrite it? [y/N]: y

Summary
  Policy    app01
  Copy      cr-copy-app01-20261124103417   (created 2026-11-24 10:34, expires 2026-12-06)
  Sandbox   app01-20261124103418   (no mount)
  Target    /data/col1/app01 on 10.0.0.21   [OVERWRITE]

Continue? [y/N]: y

[1/2] Creating sandbox app01-20261124103418 ...
      Running 30%
      Success 100%
      OK  /data/col1/cr-app01-20261124103418

[2/2] Fastcopy /data/col1/cr-app01-20261124103418 -> /data/col1/app01 ...
      OK  (3s)

Done: /data/col1/cr-app01-20261124103418 -> /data/col1/app01

Create another sandbox? [y/N]:
```

## Requirements

| | |
|---|---|
| Python | 3.6+ (standard library only, nothing to `pip install`) |
| SSH | system `ssh` client; OpenSSH **8.4+** to pass the DD password non-interactively (`SSH_ASKPASS_REQUIRE`). With an older client, leave the password empty and use an SSH key. |
| Network | management host → CR `:14778` (HTTPS), → vault DD `:22` |
| CR | REST API with login at `/cr/v9/auth/login` and resources under `/cr/v8` (CR 19.22+); user permitted to create sandboxes |
| DD | user with the **admin** role (`fastcopy force/update` and `mtree create` need it) |

## Installation

```bash
git clone <repo-url> && cd cr-sandbox-fastcopy
chmod +x cr_sandbox_fastcopy.py
```

Set the default CR and DD addresses at the top of the script:

```python
DEFAULT_CR_HOST = "cr.example.local"
DEFAULT_DD_HOST = "vault-dd.example.local"
```

Usernames are never stored. The script asks for them at start, or reads them from options or environment variables.

## Usage

```bash
./cr_sandbox_fastcopy.py                                  # fully interactive
./cr_sandbox_fastcopy.py --policy app01 --latest --dry-run
./cr_sandbox_fastcopy.py --policy app01 --existing-sandbox cr-app01-20261124103418 --update
./cr_sandbox_fastcopy.py --host 10.0.0.25 --dd 10.0.0.21 -v
```

### Options

**General**

| Option | Description |
|---|---|
| `--dry-run` | Resolve everything and print the summary; execute nothing |
| `-v`, `--verbose` | Show IDs, the REST request body and raw DD output |
| `-y`, `--yes` | No confirmation prompts; single run; existing target is **not** overwritten unless `--force`/`--update` is given |
| `--once` | Do not ask for another sandbox at the end |

**Cyber Recovery**

| Option | Description |
|---|---|
| `--host` | CR host (default: `DEFAULT_CR_HOST`) |
| `--port` | CR REST port (default `14778`) |
| `--user`, `--password` | CR credentials (env `CR_USER`, `CR_PASSWORD`) |
| `--policy` | Policy name; skips policy selection on the first run |
| `--copy-id` / `--latest` | Pick a copy by ID or name, or take the newest one |
| `--app-id` / `--app` | CR application (the API requires `appID`); auto-selected if only one exists |
| `--sandbox-name` | Sandbox name (default `<policy>-<copy timestamp>`, adjusted to CR naming rules) |
| `--existing-sandbox MTREE` | Skip sandbox creation and fastcopy from an existing sandbox MTree |
| `--poll`, `--wait-timeout` | Job polling interval and timeout, in seconds |
| `--verify-ssl` | Verify the CR TLS certificate (off by default because of self-signed certs) |

**Data Domain**

| Option | Description |
|---|---|
| `--dd` | Vault DD host (default: `DEFAULT_DD_HOST`; `''` = host taken from the replication context) |
| `--dd-user`, `--dd-password` | DD credentials (env `DD_USER`, `DD_PASSWORD`; empty password = SSH key) |
| `--dd-port` | SSH port (default `22`) |
| `--dest` | Set the target MTree yourself and skip the replication lookup |
| `--force` / `--update` | Fastcopy mode for an existing target, without asking |
| `--create-dest` | Create a missing target MTree without asking |
| `--ssh-opt` | Extra ssh option, repeatable (e.g. `--ssh-opt=-oStrictHostKeyChecking=no`) |

Exit codes: `0` OK, `1` API / SSH / job error, `2` not found or aborted.

## Safety

- **Target MTree:** an existing target is overwritten only after you answer `y`, or when you pass `--force`. `--update` keeps the target and updates it.
- **Sandbox:** the sandbox is never mounted, because `mountAction` is not sent.
- **Summary first:** nothing is executed before the summary is confirmed. Use `--dry-run` to see the plan only.
- **Fastcopy rejected:** if DD rejects the fastcopy (e.g. missing admin role), the sandbox stays in place. The script prints the command that reruns only the fastcopy with `--existing-sandbox`.
- **Passwords:**
  - they are kept in memory only;
  - the DD password reaches `ssh` through a temporary `SSH_ASKPASS` helper script, which never holds the password and is deleted right after login;
  - one SSH ControlMaster connection is reused for all DD commands.

## Notes and limitations

- **Sandbox MTree name:** CR builds it from the sandbox name with a prefix (`cr-` or `cr-sb-`). The script finds the real MTree through the CR sandboxes API, or as a new entry in `mtree list` compared with the state before creation. If several new MTrees appear at once, it asks which one is the sandbox.
- **Target name:** taken from the replication **source** MTree (`replication show config <ctx>`). If that is not what you want, use `--dest`.
- **Tested against:** CR 19.22 (`/cr/v9/auth/login`, `/cr/v8/*`, header `X-CR-AUTH-TOKEN`) and DDVE with DDOS CLI fastcopy syntax `filesys fastcopy [force|update|retention-lock] source … destination …`.
- **Older CR releases:** `/cr/v7/login` has different endpoints and is not supported by this script.

## Disclaimer

This is not an official Dell tool. Test it in a lab first. Fastcopy with `force` irreversibly replaces the content of the target MTree.
