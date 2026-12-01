#!/usr/bin/env python3
"""
cr_sandbox_fastcopy.py - Cyber Recovery sandbox + Data Domain fastcopy in one flow.

  1. CR   : pick policy -> copy -> app                           (REST, /cr/v9 login, /cr/v8 reads)
  2. DD   : resolve replication context of the copy               (SSH: replication show config <ctx>)
            destination MTree = /data/col1/<name of replication SOURCE MTree>
            missing -> ask to create it, existing -> ask to overwrite
  3. plan : short summary, one confirmation
  4. CR   : POST /cr/v8/actions/createsandbox (no mount), wait for job
            sandbox MTree = found via CR sandboxes API / new MTree in 'mtree list'
  5. DD   : [mtree create <dest>]  +  filesys fastcopy source <sandbox MTree> destination <dest>

Python 3 standard library + system 'ssh' (one ControlMaster connection -> DD password asked once).

Set DEFAULT_CR_HOST / DEFAULT_DD_HOST below for your environment. Users/passwords are asked at start.
After each run the script asks whether to create another sandbox (disable with --once / -y).

Examples:
  ./cr_sandbox_fastcopy.py                                   # fully interactive, built-in hosts
  ./cr_sandbox_fastcopy.py --policy app01 --latest --dry-run
  ./cr_sandbox_fastcopy.py --policy app01 --existing-sandbox cr-app01-20261124103418 --update   # fastcopy only

Exit codes: 0 OK, 1 API/SSH/job error, 2 not found / aborted.
"""

import argparse
import datetime as dt
import getpass
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# ---- environment defaults (override with --host / --dd)
DEFAULT_CR_HOST = "cr.example.local"      # CR management server
DEFAULT_DD_HOST = "vault-dd.example.local"  # Data Domain in the vault

LOGIN_PATH = "/cr/v9/auth/login"
API = "/cr/v8"
TOKEN_KEYS = ("accessToken", "token", "access_token")
COPY_FIELDS = ["id", "copyName", "creationDate", "expiresOn", "storage.mgmtddReplCtxName"]
TIME_FIELDS = {"creationdate", "expireson", "createtime", "creationtime", "starttime", "endtime"}
TERMINAL_OK = {"success", "succeeded", "completed", "complete", "done", "ok"}
TERMINAL_BAD = {"failed", "failure", "error", "cancelled", "canceled", "aborted", "critical"}
MTREE_ROOT = "/data/col1"
MTREE_RE = re.compile(r"(/data/col\d+/[^\s,|]+)")


# ============================================================== generic helpers
def dig(d, dotted):
    """Nested value by dotted key, case-insensitive per level."""
    for part in dotted.split("."):
        if isinstance(d, list) and part.isdigit():
            d = d[int(part)] if int(part) < len(d) else None
            continue
        if not isinstance(d, dict):
            return ""
        d = d[part] if part in d else next((v for k, v in d.items() if k.lower() == part.lower()), None)
    return "" if d is None else d


def first(d, *keys):
    for k in keys:
        v = dig(d, k)
        if v not in ("", None):
            return v
    return ""


def fmt_time(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return v
    if x <= 0:
        return v
    if x > 1e11:
        x /= 1000
    return dt.datetime.fromtimestamp(x).strftime("%Y-%m-%d %H:%M:%S")


def show(d, dotted):
    v = dig(d, dotted)
    return fmt_time(v) if dotted.split(".")[-1].lower() in TIME_FIELDS else v


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def unwrap_list(resp):
    if isinstance(resp, list):
        return resp
    if isinstance(resp, dict):
        for k in ("policies", "copies", "apps", "applications", "sandboxes", "jobs", "items", "content", "data"):
            v = dig(resp, k)
            if isinstance(v, list):
                return v
        for v in resp.values():
            if isinstance(v, list):
                return v
    return []


def all_strings(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from all_strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from all_strings(v)
    elif isinstance(o, str):
        yield o


def table(rows, headers):
    w = [max([len(h)] + [len(str(r[i])) for r in rows]) for i, h in enumerate(headers)]
    print("  ".join(h.ljust(x) for h, x in zip(headers, w)))
    print("-" * (sum(w) + 2 * (len(w) - 1)))
    for r in rows:
        print("  ".join(str(v).ljust(x) for v, x in zip(r, w)))


def pick_number(prompt, n):
    while True:
        ans = input(f"\n{prompt} [1-{n}, q=quit]: ").strip().lower()
        if ans in ("q", "quit", ""):
            raise KeyboardInterrupt
        if ans.isdigit() and 1 <= int(ans) <= n:
            return int(ans) - 1
        print("Invalid choice.")


def ask_required(prompt):
    while True:
        ans = input(f"{prompt}: ").strip()
        if ans:
            return ans


def yes_no(prompt):
    return input(f"{prompt} [y/N]: ").strip().lower() in ("y", "yes")


# ============================================================== Cyber Recovery
class AuthError(RuntimeError):
    """Wrong user/password (CR or DD)."""


class CR:
    def __init__(self, host, port, verify_ssl, timeout):
        self.root = f"https://{host}:{port}"
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        if not verify_ssl:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.headers = {}

    def _req(self, method, path, body=None, root=False):
        url = self.root + ("" if root else API) + path
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Accept": "application/json", "Content-Type": "application/json", **self.headers}
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                raw = r.read().decode()
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {url}: HTTP {e.code} {e.read().decode(errors='replace')[:500]}")

    def login(self, user, password):
        try:
            resp = self._req("POST", LOGIN_PATH, {"username": user, "password": password}, root=True)
        except RuntimeError as e:
            if re.search(r"HTTP (400|401|403)\b", str(e)):
                raise AuthError(f"CR login failed for {user}@{urllib.parse.urlparse(self.root).hostname} - wrong user or password.")
            raise
        token = next((resp[k] for k in TOKEN_KEYS if isinstance(resp, dict) and resp.get(k)), None)
        if not token:
            raise RuntimeError(f"CR login OK but no token in response keys: {list(resp)}")
        self.headers = {"X-CR-AUTH-TOKEN": token}

    def get(self, path):
        return self._req("GET", path)

    def post(self, path, body):
        return self._req("POST", path, body)


def pol_name(p):
    return str(first(p, "name", "policyName", "displayName"))


def app_name(a):
    return first(a, "name", "displayName", "hostname", "appHostname", "host", "fqdn")


def app_row(a):
    return [first(a, "id", "appID"), app_name(a), first(a, "type", "appType"), first(a, "hostname", "host")]


def choose_policy(policies, name):
    policies.sort(key=lambda p: pol_name(p).lower())
    if name:
        pol = next((p for p in policies if pol_name(p) == name), None)
        if not pol:
            raise LookupError(f"Policy '{name}' not found. Available: "
                              + ", ".join(pol_name(p) for p in policies))
        return pol
    print()
    table([[i, pol_name(p), first(p, "type", "policyType"), first(p, "state", "status", "enabled"), first(p, "id")]
           for i, p in enumerate(policies, 1)], ["#", "Policy", "Type", "State", "ID"])
    return policies[pick_number("Select policy", len(policies))]


def choose_copy(copies, copy_id, latest):
    copies.sort(key=lambda c: num(dig(c, "creationDate")), reverse=True)
    if copy_id:
        c = next((c for c in copies if copy_id in (dig(c, "id"), dig(c, "copyName"))), None)
        if not c:
            raise LookupError(f"Copy '{copy_id}' not found in policy")
        return c
    if latest:
        return copies[0]
    print()
    table([[i] + [show(c, f) for f in COPY_FIELDS] for i, c in enumerate(copies, 1)], ["#"] + COPY_FIELDS)
    return copies[pick_number("Select copy", len(copies))]


def choose_app(cr, app_id, app_name_arg):
    if app_id:
        return app_id, "given by --app-id"
    apps = unwrap_list(cr.get("/apps"))
    if app_name_arg:
        a = next((a for a in apps if app_name_arg.lower() in {str(x).lower() for x in app_row(a) if x}), None)
        if not a:
            raise LookupError(f"App '{app_name_arg}' not found")
    elif not apps:
        raise LookupError("No applications configured in CR (API requires appID)")
    elif len(apps) == 1:
        a = apps[0]
        print(f"\nApplication: {app_name(a) or first(a, 'type')}")
    else:
        print()
        table([[i] + app_row(a) for i, a in enumerate(apps, 1)], ["#", "App ID", "Name", "Type", "Host"])
        a = apps[pick_number("Select application", len(apps))]
    return first(a, "id", "appID"), f"{app_name(a) or '-'} / {first(a, 'type')}"


def sanitize_sandbox_name(name):
    """CR rule: start with alphanumeric, then only alphanumerics, '-' or '_'."""
    name = re.sub(r"[^A-Za-z0-9_-]", "-", name.strip())
    name = re.sub(r"^[^A-Za-z0-9]+", "", name)
    return name or "sandbox"


def default_sandbox_name(policy, copy):
    stamp = re.sub(r"\D", "", str(show(copy, "creationDate"))[:19]) or dt.datetime.now().strftime("%Y%m%d%H%M%S")
    return sanitize_sandbox_name(f"{policy}-{stamp}" if policy else f"sb-{stamp}")


def find_job_id(resp):
    if isinstance(resp, str):
        return resp
    for k in ("jobID", "jobId", "job_id", "id", "job.id", "job.jobID"):
        v = dig(resp, k)
        if v:
            return str(v)
    return ""


def wait_job(cr, policy_id, job_id, interval, timeout):
    t0, last = time.time(), None
    while time.time() - t0 < timeout:
        try:
            job = cr.get(f"/policies/{policy_id}/jobs/{job_id}")
        except RuntimeError as e:
            print(f"      poll error: {e}")
            time.sleep(interval)
            continue
        status = str(first(job, "status", "state", "jobStatus"))
        progress = first(job, "progress", "percentComplete")
        cur = f"{status} {progress}%".replace("%%", "%") if progress != "" else status
        if cur != last:
            print(f"      {cur}")
            last = cur
        if status.lower() in TERMINAL_OK:
            return True, job
        if status.lower() in TERMINAL_BAD:
            return False, job
        time.sleep(interval)
    print("      timeout waiting for CR job")
    return False, None


def sandbox_mtree_from_cr(cr, policy_id, sandbox_name):
    """Look up sandbox in CR and return any /data/colN/... path it references."""
    try:
        sbs = unwrap_list(cr.get(f"/policies/{policy_id}/sandboxes"))
    except RuntimeError:
        return ""
    for sb in sbs:
        if sandbox_name in [s for s in all_strings(sb)] or any(sandbox_name in s for s in all_strings(sb)):
            for s in all_strings(sb):
                m = MTREE_RE.search(s)
                if m:
                    return mtree_of(m.group(1))
    return ""


# ============================================================== Data Domain (SSH)
ASKPASS_SCRIPT = "#!/bin/sh\nprintf '%s\\n' \"$CR_SBX_DD_PW\"\n"


class DD:
    def __init__(self, host, user, port, ssh_opts, password=None):
        self.target = f"{user}@{host}"
        self.password = password
        self.ctl = os.path.join(tempfile.gettempdir(), f"cr_sbx_fc_{os.getpid()}.sock")
        self.base = ["ssh", "-p", str(port), "-o", "ControlMaster=auto", "-o", f"ControlPath={self.ctl}",
                     "-o", "ControlPersist=900", "-o", "ConnectTimeout=15"] + ssh_opts
        self.opened = False

    def open(self):
        argv = self.base + ["-o", "ControlMaster=yes", "-fN", self.target]
        if not self.password:  # SSH key / agent, or interactive ssh prompt
            r = subprocess.run(argv)
        else:
            # feed the password via SSH_ASKPASS (works for password and keyboard-interactive auth)
            fd, helper = tempfile.mkstemp(prefix="cr_sbx_askpass_", suffix=".sh")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(ASKPASS_SCRIPT)
                os.chmod(helper, 0o700)
                env = dict(os.environ, SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE="force",
                           DISPLAY=os.environ.get("DISPLAY", "none"), CR_SBX_DD_PW=self.password)
                r = subprocess.run(argv + ["-o", "NumberOfPasswordPrompts=1"], env=env,
                                   stdin=subprocess.DEVNULL, start_new_session=True,
                                   stderr=subprocess.PIPE, universal_newlines=True)
                err = "\n".join(l for l in (r.stderr or "").splitlines()
                                if "Data Domain" not in l and l.strip())
            finally:
                os.unlink(helper)
            if r.returncode != 0:
                if r.returncode == 255 and re.search(r"denied|authentication|password", err, re.I):
                    raise AuthError(f"DD login failed for {self.target} - wrong user or password.")
                raise RuntimeError(f"SSH connection to {self.target} failed (rc={r.returncode}): {err}")
        if r.returncode != 0:
            raise RuntimeError(f"SSH connection to {self.target} failed (rc={r.returncode})")
        self.opened = True

    def alive(self):
        r = subprocess.run(self.base + ["-O", "check", self.target],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return r.returncode == 0

    def run(self, cmd, check=True, answer=None, tty=False):
        argv = self.base + (["-tt"] if tty else []) + [self.target, cmd]
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           input=(answer + "\n") if answer is not None else None)
        out = (r.stdout + r.stderr).replace("\r", "").strip()
        if check and (r.returncode != 0 or re.search(r"\*\*\*|incorrect syntax|denied", out, re.I)):
            raise RuntimeError(f"'{cmd}' failed (rc={r.returncode}):\n{out}")
        return out

    def mtrees(self):
        return set(mtree_of(m) for m in MTREE_RE.findall(self.run("mtree list")))

    def close(self):
        if self.opened:
            subprocess.run(self.base + ["-O", "exit", self.target],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            os.unlink(self.ctl)
        except OSError:
            pass


def mtree_of(path):
    return "/".join(path.rstrip("/").split("/")[:4])


def parse_ctx(ctx):
    """mtree://host/data/col1/name -> (host, /data/col1/name)"""
    m = re.match(r"mtree://([^/]+)(/data/col\d+/[^\s]+)", str(ctx))
    return (m.group(1), mtree_of(m.group(2))) if m else ("", "")


def replication_source(dd, ctx):
    """Return source MTree URL of replication context <ctx> (ctx = destination URL on vault DD)."""
    out = dd.run(f"replication show config {ctx}", check=False)
    urls = re.findall(r"mtree://[^\s|,]+", out)
    src = [u for u in urls if u.rstrip("/") != ctx.rstrip("/")]
    m = re.search(r"source\s*[:=]?\s*(mtree://\S+)", out, re.I)
    if m:
        return m.group(1), out
    return (src[0] if src else ""), out


def run_fastcopy(dd, cmd, needs_yes):
    if not needs_yes:
        return dd.run(cmd)
    out = dd.run(cmd, answer="yes")
    if "are you sure" in out.lower() and "fastcopy status" not in out.lower():
        print("(DD did not read the answer from stdin, retrying with a pseudo-terminal)")
        out = dd.run(cmd, answer="yes", tty=True)
    return out


# ============================================================== main
def run_once(args, cr, get_dd):
    """One sandbox + fastcopy cycle. Returns exit code."""
    # ---------------------------------------------------------- 1. CR selection

    policies = unwrap_list(cr.get("/policies"))
    if not policies:
        raise LookupError("No policies found")
    pol = choose_policy(policies, args.policy)
    pname, pid = pol_name(pol), first(pol, "id", "policyId")

    copies = unwrap_list(cr.get(f"/policies/{pid}/copies"))
    if not copies and not args.existing_sandbox:
        raise LookupError(f"Policy '{pname}' has no copies")
    copy = choose_copy(copies, args.copy_id, args.latest) if copies else {}

    if not args.existing_sandbox:
        app_id, app_label = choose_app(cr, args.app_id, args.app)

    # ---------------------------------------------------------- 2. DD / replication
    ctx = str(dig(copy, "storage.mgmtddReplCtxName"))
    if not ctx:
        details = cr.get(f"/policies/{pid}")
        ctx = next((s for s in all_strings(details) if s.startswith("mtree://")), "")
    ctx_host, ctx_mtree = parse_ctx(ctx)
    dd_host = args.dd or ctx_host
    if not dd_host:
        raise LookupError("Cannot determine DD host (no replication context) - use --dd")

    v = args.verbose
    dd = get_dd(dd_host)
    mtrees_before = dd.mtrees()

    if args.dest:
        dest = args.dest if args.dest.startswith("/data/") else f"{MTREE_ROOT}/{args.dest}"
        src_url = "--dest"
    else:
        if not ctx:
            raise LookupError("No replication context found for policy - use --dest")
        src_url, raw = replication_source(dd, ctx)
        if not src_url:
            raise LookupError(f"Cannot find replication source for {ctx}. DD output:\n{raw}")
        dest = f"{MTREE_ROOT}/{parse_ctx(src_url)[1].split('/')[-1]}"
    if v:
        print(f"\nReplication: {src_url} -> {ctx}")

    dest_exists = dest in mtrees_before
    create_dest = False
    print()
    if not dest_exists:
        create_dest = args.create_dest or yes_no(f"{dest} does not exist. Create it?")
        if not create_dest:
            print("Aborted.")
            return 2

    # ---------------------------------------------------------- 3. plan
    sb_name = sanitize_sandbox_name(args.sandbox_name) if args.sandbox_name else default_sandbox_name(pname, copy)
    if args.sandbox_name and sb_name != args.sandbox_name:
        print(f"Note: sandbox name changed to {sb_name} (CR naming rules)")
    if args.existing_sandbox:
        sb_mtree = args.existing_sandbox if args.existing_sandbox.startswith("/data/") \
            else f"{MTREE_ROOT}/{args.existing_sandbox}"
        if sb_mtree not in mtrees_before:
            raise LookupError(f"Sandbox MTree {sb_mtree} not found on {dd_host}")
    body = None
    if not args.existing_sandbox:
        body = {"policyID": pid, "copyID": dig(copy, "id"), "sandboxName": sb_name, "appID": app_id}

    if dest_exists and not (args.force or args.update):
        if args.yes or not yes_no(f"{dest} already exists. Overwrite it?"):
            print("Aborted.")
            return 2
        args.force = True
    fc_mode = "update " if args.update else "force "
    needs_yes = False

    if dest_exists:
        dest_note = "OVERWRITE" if args.force else "update"
    else:
        dest_note = "new"
    print("\nSummary")
    print(f"  Policy    {pname}")
    if copy:
        print(f"  Copy      {dig(copy, 'copyName') or dig(copy, 'id')}   "
              f"(created {str(show(copy, 'creationDate'))[:16]}, expires {str(show(copy, 'expiresOn'))[:10]})")
    if body:
        print(f"  Sandbox   {sb_name}   (no mount)")
    else:
        print(f"  Sandbox   {sb_mtree}   (existing)")
    print(f"  Target    {dest} on {dd_host}   [{dest_note}]")
    if v:
        print(f"  IDs       policy {pid}, copy {dig(copy, 'id')}" + (f", app {app_id}" if body else ""))
        if body:
            print(f"  Request   {json.dumps(body)}")

    if args.dry_run:
        print("\n(dry-run, nothing executed)")
        return 0
    if not args.yes and not yes_no("\nContinue?"):
        print("Aborted.")
        return 2

    # ---------------------------------------------------------- 4. sandbox
    step, steps = 1, (1 if body else 0) + (1 if create_dest else 0) + 1
    if body:
        print(f"\n[{step}/{steps}] Creating sandbox {sb_name} ...")
        step += 1
        resp = cr.post("/actions/createsandbox", body)
        if v:
            print(f"      response: {json.dumps(resp, default=str)}")
        job_id = find_job_id(resp)
        if job_id:
            ok, job = wait_job(cr, pid, job_id, args.poll, args.wait_timeout)
            if not ok:
                print(f"Sandbox job failed:\n{json.dumps(job, indent=2, default=str)[:2000]}")
                return 1
        else:
            print("      (no job ID returned - waiting for the sandbox MTree on DD)")

        sb_mtree, t0 = "", time.time()
        while not sb_mtree and time.time() - t0 < args.wait_timeout:
            sb_mtree = sandbox_mtree_from_cr(cr, pid, sb_name)
            now = dd.mtrees()
            if sb_mtree and sb_mtree not in now:
                sb_mtree = ""
            if not sb_mtree:
                new = sorted(now - mtrees_before)
                named = [x for x in new if sb_name in x] or new
                if len(named) == 1:
                    sb_mtree = named[0]
                elif len(named) > 1:
                    print("      Several new MTrees appeared:")
                    for i, x in enumerate(named, 1):
                        print(f"        {i}) {x}")
                    sb_mtree = named[pick_number("Which one is the sandbox", len(named))]
            if not sb_mtree:
                time.sleep(args.poll)
        if not sb_mtree:
            print("ERROR: sandbox MTree not found on DD. Re-run with --existing-sandbox <MTREE>.")
            return 1
        print(f"      OK  {sb_mtree}")

    # ---------------------------------------------------------- 5. DD
    if create_dest:
        print(f"\n[{step}/{steps}] Creating {dest} ...")
        step += 1
        out = dd.run(f"mtree create {dest}")
        if v:
            print(f"      {out}")
        print("      OK")

    fc = f"filesys fastcopy {fc_mode}source {shlex.quote(sb_mtree)} destination {shlex.quote(dest)}"
    print(f"\n[{step}/{steps}] Fastcopy {sb_mtree} -> {dest} ...")
    if v:
        print(f"      {fc}")
    t0 = time.time()
    try:
        out = run_fastcopy(dd, fc, needs_yes)
    except RuntimeError as e:
        msg = str(e).lower()
        if "only admin users" in msg or "destination already exists" in msg:
            print(f"      FAILED: {str(e).splitlines()[-1].strip('* ')}")
            print(f"      DD user '{args.dd_user}' needs the admin role.")
            print(f"      Sandbox exists - after fixing rights run only the fastcopy:")
            print(f"      {os.path.basename(sys.argv[0])} --policy {pname} "
                  f"--existing-sandbox {sb_mtree.split('/')[-1]} {'--update' if args.update else '--force'}")
            return 1
        raise
    status = next((l.strip() for l in out.splitlines() if "fastcopy status" in l.lower()), "")
    if v or not status:
        print(f"      {out}")
    if not status:
        print("      WARNING: no 'Fastcopy status' in DD output - verify on DD.")
    else:
        print(f"      OK  ({time.time() - t0:.0f}s)")
    print(f"\nDone: {sb_mtree} -> {dest}")
    return 0



def main():
    ap = argparse.ArgumentParser(description="CR sandbox (no mount) + DD fastcopy to replication-source-named MTree.")
    g = ap.add_argument_group("Cyber Recovery")
    g.add_argument("--host", default=DEFAULT_CR_HOST, help=f"CR management host (default {DEFAULT_CR_HOST})")
    g.add_argument("--port", type=int, default=14778)
    g.add_argument("--user", default=os.environ.get("CR_USER"), help="CR user (asked if not given)")
    g.add_argument("--password", default=os.environ.get("CR_PASSWORD"), help="or env CR_PASSWORD")
    g.add_argument("--policy", help="policy name (default: interactive)")
    s = g.add_mutually_exclusive_group()
    s.add_argument("--copy-id")
    s.add_argument("--latest", action="store_true")
    a = g.add_mutually_exclusive_group()
    a.add_argument("--app-id")
    a.add_argument("--app")
    g.add_argument("--sandbox-name", help="default: <policy>-<copy timestamp> (CR may prefix cr-sb-)")
    g.add_argument("--existing-sandbox", metavar="MTREE",
                   help="skip sandbox creation, use this existing sandbox MTree as fastcopy source")
    g.add_argument("--poll", type=int, default=10)
    g.add_argument("--wait-timeout", type=int, default=1800)
    g.add_argument("--verify-ssl", action="store_true")
    d = ap.add_argument_group("Data Domain")
    d.add_argument("--dd", default=DEFAULT_DD_HOST,
                   help=f"vault DD host/IP for SSH (default {DEFAULT_DD_HOST}; '' = host from replication context)")
    d.add_argument("--dd-user", default=os.environ.get("DD_USER"), help="DD user (asked if not given)")
    d.add_argument("--dd-port", type=int, default=22)
    d.add_argument("--dd-password", default=os.environ.get("DD_PASSWORD"),
                   help="or env DD_PASSWORD; empty at prompt = use SSH key")
    d.add_argument("--dest", help="override destination MTree (skip replication lookup)")
    m = d.add_mutually_exclusive_group()
    m.add_argument("--update", action="store_true", help="(DD admin only) fastcopy update")
    m.add_argument("--force", action="store_true", help="(DD admin only) fastcopy force")
    d.add_argument("--create-dest", action="store_true", help="create missing destination without asking")
    d.add_argument("--ssh-opt", action="append", default=[])
    ap.add_argument("--dry-run", action="store_true", help="resolve everything, execute nothing")
    ap.add_argument("--verbose", "-v", action="store_true", help="show IDs, requests and raw DD output")
    ap.add_argument("--yes", "-y", action="store_true", help="no final confirmation (single run, no loop)")
    ap.add_argument("--once", action="store_true", help="do not ask for another sandbox at the end")
    args = ap.parse_args()


    dds = {}
    dd_password = None

    def get_dd(host):
        dd = dds.get(host)
        if dd and not dd.alive():
            dd.close()
            dd = None
        if not dd:
            dd = DD(host, args.dd_user, args.dd_port, args.ssh_opt, dd_password)
            dd.open()
            dds[host] = dd
            print(f"# DD connected: {dd.target}", file=sys.stderr)
        return dd

    first_run = dict(policy=args.policy, copy_id=args.copy_id, latest=args.latest,
                     existing_sandbox=args.existing_sandbox, sandbox_name=args.sandbox_name, dest=args.dest)
    force0, update0 = args.force, args.update
    rc, iteration = 0, 0
    try:
        # ------------------------------------------------ credentials for both systems, up front
        print(f"Cyber Recovery : {args.host}")
        print(f"Data Domain    : {args.dd or '(from replication context)'}\n")
        tries = 3
        # ---- CR
        args.user = args.user or ask_required("CR user")
        password = args.password
        for attempt in range(1, tries + 1):
            if password is None or attempt > 1:
                password = getpass.getpass(f"CR password for {args.user}@{args.host}: ")
            try:
                CR(args.host, args.port, args.verify_ssl, 60).login(args.user, password)
                print(f"  CR  {args.user}@{args.host}: OK")
                break
            except AuthError as e:
                print(f"  {e}" + (f" Try again ({attempt}/{tries})." if attempt < tries else ""))
        else:
            print("ERROR: CR login failed.", file=sys.stderr)
            return 1

        # ---- DD
        args.dd_user = args.dd_user or ask_required("DD user")
        dd_password = args.dd_password
        for attempt in range(1, tries + 1):
            if dd_password is None or attempt > 1:
                dd_password = getpass.getpass(f"DD password for {args.dd_user} (empty = SSH key): ")
            if not args.dd:
                break  # DD host known only after replication lookup
            try:
                get_dd(args.dd)
                print(f"  DD  {args.dd_user}@{args.dd}: OK")
                break
            except AuthError as e:
                print(f"  {e}" + (f" Try again ({attempt}/{tries})." if attempt < tries else ""))
        else:
            print("ERROR: DD login failed.", file=sys.stderr)
            return 1

        while True:
            iteration += 1
            if iteration > 1:
                # selections from the command line apply to the first run only
                for k in first_run:
                    setattr(args, k, False if k == "latest" else None)
                print(f"\n#################### RUN {iteration} ####################")
            args.force, args.update = force0, update0
            try:
                cr = CR(args.host, args.port, args.verify_ssl, 60)
                cr.login(args.user, password)  # fresh token every run
                rc = run_once(args, cr, get_dd)
            except KeyboardInterrupt:
                print("\nAborted.", file=sys.stderr)
                rc = 2
            except LookupError as e:
                print(f"ERROR: {e}", file=sys.stderr)
                rc = 2
            except (RuntimeError, urllib.error.URLError, OSError) as e:
                print(f"ERROR: {e}", file=sys.stderr)
                rc = 1
            if args.yes or args.once or args.dry_run:
                break
            try:
                if not yes_no("\nCreate another sandbox?"):
                    break
            except (KeyboardInterrupt, EOFError):
                print()
                break
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        rc = 2
    except (RuntimeError, urllib.error.URLError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        rc = 1
    finally:
        for dd in dds.values():
            dd.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
