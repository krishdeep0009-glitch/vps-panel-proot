#!/usr/bin/env python3
"""NVM Panel - LXC/LXD/Incus VPS management panel (Linux only)."""
import fcntl, json, os, pty, re, secrets, shutil, signal, socket, sqlite3
import string, struct, subprocess, termios, threading, time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

import psutil
from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from flask_sock import Sock
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("NVM_DATA", os.path.join(BASE, "data"))
DB_PATH = os.path.join(DATA, "nvm.db")
LXC = os.environ.get("NVM_LXC") or ("incus" if shutil.which("incus") else "lxc")
IS_INCUS = os.path.basename(LXC) == "incus"
PORT = int(os.environ.get("NVM_PORT", "5000"))

os.makedirs(DATA, mode=0o700, exist_ok=True)


def secret_file(name, generator):
    path = os.path.join(DATA, name)
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(generator())
    with open(path, "rb") as f:
        return f.read()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=secret_file("session.key", lambda: secrets.token_bytes(48)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NVM_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    SOCK_SERVER_OPTIONS={"ping_interval": 25},
)
sock = Sock(app)
fernet = Fernet(secret_file("vault.key", Fernet.generate_key))

DEFAULT_SETTINGS = {
    "panel_name": "NVM Panel", "logo_url": "", "background_url": "",
    "overlay": "70", "accent": "#6366f1", "announcement": "",
    "maintenance": "0", "allow_reinstall": "1", "max_snapshots": "3",
    "max_forwards": "5", "port_start": "20000", "port_end": "29999",
    "os_templates": "\n".join([
        "Ubuntu 24.04|images:ubuntu/24.04", "Ubuntu 22.04|images:ubuntu/22.04",
        "Debian 12|images:debian/12", "AlmaLinux 9|images:almalinux/9",
        "Rocky Linux 9|images:rockylinux/9", "Alpine 3.21|images:alpine/3.21"]),
}

NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9-]{1,38}[a-zA-Z0-9]$")
USER_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
SNAP_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,30}$")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._/-]*$")


# ───────────────────────── Database ─────────────────────────
@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def q(sql, args=(), one=False):
    with db() as con:
        rows = con.execute(sql, args).fetchall()
    return (rows[0] if rows else None) if one else rows


def ex(sql, args=()):
    with db() as con:
        cur = con.execute(sql, args)
        return cur.lastrowid, cur.rowcount


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def later(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
          email TEXT DEFAULT '', password TEXT NOT NULL, role TEXT DEFAULT 'user',
          active INTEGER DEFAULT 1, session_ver INTEGER DEFAULT 1,
          created TEXT, last_login TEXT);
        CREATE TABLE IF NOT EXISTS vps(
          id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, label TEXT DEFAULT '',
          owner_id INTEGER NOT NULL REFERENCES users(id),
          os_name TEXT, image TEXT, cpu INTEGER, ram INTEGER, disk INTEGER,
          console_pass TEXT, suspended INTEGER DEFAULT 0, suspend_reason TEXT DEFAULT '',
          expires TEXT, warned INTEGER DEFAULT 0, task TEXT DEFAULT '',
          error TEXT DEFAULT '', created TEXT);
        CREATE TABLE IF NOT EXISTS forwards(
          id INTEGER PRIMARY KEY, vps_id INTEGER REFERENCES vps(id) ON DELETE CASCADE,
          proto TEXT, host_port INTEGER, container_port INTEGER, UNIQUE(proto,host_port));
        CREATE TABLE IF NOT EXISTS notifications(
          id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
          title TEXT, message TEXT, level TEXT DEFAULT 'info',
          seen INTEGER DEFAULT 0, created TEXT);
        CREATE TABLE IF NOT EXISTS activity(
          id INTEGER PRIMARY KEY, user_id INTEGER, username TEXT,
          action TEXT, ip TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
        """)
        for k, v in DEFAULT_SETTINGS.items():
            con.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
        if not con.execute("SELECT 1 FROM users").fetchone():
            con.execute("INSERT INTO users(username,password,role,created) VALUES(?,?,?,?)",
                        ("admin", generate_password_hash("admin123"), "admin", now()))
        # Recover from tasks interrupted by a restart
        con.execute("UPDATE vps SET error='Task interrupted by panel restart', task='' WHERE task!=''")


def settings():
    return {r["key"]: r["value"] for r in q("SELECT * FROM settings")}


def os_templates():
    out = []
    for line in settings()["os_templates"].splitlines():
        label, _, image = line.partition("|")
        if label.strip() and IMAGE_RE.match(image.strip()):
            out.append((label.strip(), image.strip()))
    return out


def notify(user_id, title, message, level="info"):
    ex("INSERT INTO notifications(user_id,title,message,level,created) VALUES(?,?,?,?,?)",
       (user_id, title, message, level, now()))


def log(action, user=None):
    user = user or g.get("user")
    ex("INSERT INTO activity(user_id,username,action,ip,created) VALUES(?,?,?,?,?)",
       (user["id"] if user else None, user["username"] if user else "system",
        action, request.remote_addr if request else "-", now()))


# ───────────────────────── LXC layer ─────────────────────────
class LXCError(Exception):
    pass


def lxc(*args, timeout=120, stdin=None):
    try:
        p = subprocess.run([LXC, *args], capture_output=True, text=True, timeout=timeout,
                           input=stdin, stdin=subprocess.DEVNULL if stdin is None else None)
    except FileNotFoundError:
        raise LXCError(f"'{LXC}' is not installed on this host")
    except subprocess.TimeoutExpired:
        raise LXCError("The container operation timed out")
    if p.returncode != 0:
        raise LXCError((p.stderr or p.stdout).strip()[-400:] or "LXC command failed")
    return p.stdout


_cache = {"at": 0, "data": {}, "ok": True}
_cpu_prev = {}
_cache_lock = threading.Lock()


def live_state(force=False):
    """Return {name: info} for all containers, cached for 3 seconds."""
    with _cache_lock:
        if not force and time.time() - _cache["at"] < 3:
            return _cache["data"]
        try:
            raw = json.loads(lxc("list", "--format", "json", timeout=30))
            ok = True
        except (LXCError, ValueError):
            raw, ok = [], False
        t, data = time.time(), {}
        for c in raw:
            st = c.get("state") or {}
            ip, rx, tx = "", 0, 0
            for nic, info in (st.get("network") or {}).items():
                if nic == "lo":
                    continue
                if nic.startswith("eth"):
                    counters = info.get("counters") or {}
                    rx += counters.get("bytes_received", 0)
                    tx += counters.get("bytes_sent", 0)
                    for a in info.get("addresses") or []:
                        if a["family"] == "inet" and a["scope"] == "global":
                            ip = ip or a["address"]
            cpu_ns = (st.get("cpu") or {}).get("usage", 0)
            prev = _cpu_prev.get(c["name"])
            cpu = 0.0
            if prev and t > prev[0]:
                cpu = max(0.0, (cpu_ns - prev[1]) / 1e9 / (t - prev[0]) * 100)
            _cpu_prev[c["name"]] = (t, cpu_ns)
            data[c["name"]] = {
                "status": c.get("status", "Unknown").lower(), "ip": ip, "rx": rx, "tx": tx,
                "cpu_raw": cpu, "mem": (st.get("memory") or {}).get("usage", 0),
                "disk": ((st.get("disk") or {}).get("root") or {}).get("usage", 0),
            }
        _cache.update(at=t, data=data, ok=ok)
        return data


def vps_view(row):
    d = dict(row)
    d.pop("console_pass", None)
    live = live_state().get(row["name"])
    status = live["status"] if live else ("missing" if _cache["ok"] else "unknown")
    if row["task"]:
        status = row["task"]
    elif row["suspended"]:
        status = "suspended"
    live = live or {}
    d.update(status=status, ip=live.get("ip", ""), rx=live.get("rx", 0), tx=live.get("tx", 0),
             cpu_pct=round(min(100, live.get("cpu_raw", 0) / max(1, row["cpu"])), 1),
             mem_used=live.get("mem", 0), disk_used=live.get("disk", 0),
             mem_pct=round(min(100, live.get("mem", 0) / (row["ram"] * 1048576) * 100), 1),
             expired=bool(row["expires"] and row["expires"] < now()))
    return d


def gen_password(n=18):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def set_root_password(name, password):
    lxc("exec", name, "--", "chpasswd", stdin=f"root:{password}\n", timeout=30)


def init_container(name, image, cpu, ram, disk):
    lxc("init", image, name, "-c", f"limits.cpu={cpu}", "-c", f"limits.memory={ram}MiB",
        "-c", "limits.processes=2000", "-c", "security.privileged=false",
        "-d", f"root,size={disk}GiB", timeout=900)


def boot_and_configure(name, password):
    lxc("start", name)
    for _ in range(45):
        try:
            lxc("exec", name, "--", "true", timeout=10)
            break
        except LXCError:
            time.sleep(2)
    set_root_password(name, password)
    # Allow root login on pseudo terminals (needed on some distros such as Alpine)
    lxc("exec", name, "--", "rm", "-f", "/etc/securetty", timeout=30)


def add_proxy(name, f):
    lxc("config", "device", "add", name, f"pf-{f['proto']}-{f['host_port']}", "proxy",
        f"listen={f['proto']}:0.0.0.0:{f['host_port']}",
        f"connect={f['proto']}:127.0.0.1:{f['container_port']}")


def claim(vid, task):
    return ex("UPDATE vps SET task=?, error='' WHERE id=? AND task=''", (task, vid))[1] == 1


def release(vid, error=""):
    ex("UPDATE vps SET task='', error=? WHERE id=?", (error, vid))
    _cache["at"] = 0


def provision(vid, reinstall=False):
    """Background worker for create / reinstall. The caller must claim the VPS first."""
    v = q("SELECT * FROM vps WHERE id=?", (vid,), one=True)
    name, temp = v["name"], f"{v['name']}-rebuild"
    password = fernet.decrypt(v["console_pass"].encode()).decode()
    try:
        if reinstall:
            # Build the replacement first so a failed download does not destroy data
            try:
                init_container(temp, v["image"], v["cpu"], v["ram"], v["disk"])
            except LXCError:
                if temp in live_state(True):
                    lxc("delete", temp, "--force")
                raise
            if name in live_state(True):
                lxc("delete", name, "--force")
            elif not _cache["ok"]:
                raise LXCError("Cannot verify container state")
            lxc("move", temp, name)
        else:
            init_container(name, v["image"], v["cpu"], v["ram"], v["disk"])
        boot_and_configure(name, password)
        for f in q("SELECT * FROM forwards WHERE vps_id=?", (vid,)):
            add_proxy(name, f)
        # Suspension may have happened while we were working
        if q("SELECT suspended FROM vps WHERE id=?", (vid,), one=True)["suspended"]:
            lxc("stop", name, "--force")
        release(vid)
        notify(v["owner_id"], "VPS ready", f"{name} has been {'reinstalled' if reinstall else 'created'}.", "success")
    except Exception as e:
        release(vid, str(e))
        notify(v["owner_id"], "VPS task failed", f"{name}: provisioning failed. Contact an administrator.", "danger")


def stop_container(name):
    if live_state(True).get(name, {}).get("status") == "stopped":
        return
    try:
        lxc("stop", name, "--timeout", "30", timeout=45)
    except LXCError:
        lxc("stop", name, "--force")


def suspend_vps(v, reason):
    ex("UPDATE vps SET suspended=1, suspend_reason=? WHERE id=?", (reason, v["id"]))
    try:
        stop_container(v["name"])
    finally:
        notify(v["owner_id"], "VPS suspended", f"{v['name']}: {reason}", "danger")
        _cache["at"] = 0


def expiry_worker():
    while True:
        try:
            for v in q("SELECT * FROM vps WHERE expires IS NOT NULL AND suspended=0 AND task=''"):
                if v["expires"] < now():
                    suspend_vps(v, "Plan expired")
                elif v["expires"] < later(3) and not v["warned"]:
                    notify(v["owner_id"], "VPS expiring soon", f"{v['name']} expires {v['expires']} UTC.", "warning")
                    ex("UPDATE vps SET warned=1 WHERE id=?", (v["id"],))
        except Exception:
            app.logger.exception("Expiry worker error")
        time.sleep(60)


# ───────────────────────── Security ─────────────────────────
@app.before_request
def load_user():
    g.user = None
    uid = session.get("uid")
    if uid:
        u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
        if u and u["active"] and u["session_ver"] == session.get("ver"):
            g.user = u
        else:
            session.clear()
    if request.method == "POST":
        token = request.form.get("_csrf") or request.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(token.encode(), session.get("csrf", "").encode()) or not token:
            abort(400, "Your session token is invalid. Reload the page and try again.")
    if (g.user and g.user["role"] != "admin" and settings()["maintenance"] == "1"
            and request.endpoint not in ("logout", "static")):
        return render_template("error.html", code=503, message="The panel is under maintenance."), 503


@app.after_request
def headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    unread, weak = 0, False
    if g.get("user"):
        unread = q("SELECT COUNT(*) c FROM notifications WHERE user_id=? AND seen=0",
                   (g.user["id"],), one=True)["c"]
        weak = g.user["username"] == "admin" and check_password_hash(g.user["password"], "admin123")
    return dict(cfg=settings(), me=g.get("user"), unread=unread, weak_password=weak,
                csrf_token=session["csrf"])


@app.template_filter("size")
def size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not g.user:
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*a, **kw):
        if g.user["role"] != "admin":
            abort(403)
        return fn(*a, **kw)
    return wrapper


def get_vps(vid, usable=False):
    """Fetch a VPS only if the current user may access it."""
    v = q("SELECT * FROM vps WHERE id=?", (vid,), one=True)
    if not v or (g.user["role"] != "admin" and v["owner_id"] != g.user["id"]):
        abort(404)
    if usable and g.user["role"] != "admin" and (v["suspended"] or (v["expires"] and v["expires"] < now())):
        abort(403, "This VPS is suspended or expired.")
    return v


def form_int(key, low, high):
    try:
        value = int(request.form.get(key, ""))
    except ValueError:
        abort(400, f"{key} must be a number")
    if not low <= value <= high:
        abort(400, f"{key} must be between {low} and {high}")
    return value


def back(default="dashboard"):
    ref = request.referrer
    if ref and urlparse(ref).netloc == request.host:
        return redirect(ref)
    return redirect(url_for(default))


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def errors(e):
    return render_template("error.html", code=e.code, message=e.description), e.code


@app.errorhandler(LXCError)
def lxc_failed(e):
    flash(f"Container error: {e}" if g.user and g.user["role"] == "admin"
          else "The container operation failed. Contact an administrator.", "danger")
    return back()


# ───────────────────────── Auth ─────────────────────────
_fails = {}


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        key = request.remote_addr
        recent = [t for t in _fails.get(key, []) if time.time() - t < 300]
        if len(recent) >= 7:
            flash("Too many attempts. Try again in 5 minutes.", "danger")
        else:
            u = q("SELECT * FROM users WHERE username=?", (name,), one=True)
            if u and u["active"] and check_password_hash(u["password"], request.form.get("password", "")):
                _fails.pop(key, None)
                session.clear()
                session.permanent = True
                session.update(uid=u["id"], ver=u["session_ver"], csrf=secrets.token_hex(32))
                ex("UPDATE users SET last_login=? WHERE id=?", (now(), u["id"]))
                log("Logged in", u)
                return redirect(url_for("dashboard"))
            _fails[key] = recent + [time.time()]
            flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ───────────────────────── User pages ─────────────────────────
def my_vps(all_users=False):
    sql = "SELECT vps.*, users.username owner FROM vps JOIN users ON users.id=vps.owner_id"
    if all_users:
        rows = q(sql + " ORDER BY vps.id DESC")
    else:
        rows = q(sql + " WHERE owner_id=? ORDER BY vps.id DESC", (g.user["id"],))
    return [vps_view(r) for r in rows]


@app.route("/")
@login_required
def dashboard():
    servers = my_vps()
    notes = q("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 5", (g.user["id"],))
    return render_template("dashboard.html", servers=servers, notes=notes)


@app.route("/vps")
@login_required
def vps_list():
    return render_template("vps_list.html", servers=my_vps(), admin_view=False)


@app.route("/api/stats")
@login_required
def api_stats():
    keys = ("id", "status", "ip", "cpu_pct", "mem_pct", "mem_used", "disk_used", "rx", "tx")
    return jsonify([{k: v[k] for k in keys} for v in my_vps(g.user["role"] == "admin")])


@app.route("/vps/<int:vid>")
@login_required
def vps_detail(vid):
    v = get_vps(vid)
    owner = q("SELECT username FROM users WHERE id=?", (v["owner_id"],), one=True)["username"]
    snaps = []
    if not v["task"]:
        try:
            raw = json.loads(lxc("query", f"/1.0/instances/{v['name']}/snapshots?recursion=1", timeout=20))
            snaps = [{"name": s["name"].split("/")[-1], "created": s.get("created_at", "")[:19]} for s in raw]
        except (LXCError, ValueError):
            pass
    return render_template(
        "vps_detail.html", v=vps_view(v), owner=owner, snaps=snaps, templates_os=os_templates(),
        forwards=q("SELECT * FROM forwards WHERE vps_id=?", (vid,)),
        users=q("SELECT id,username FROM users ORDER BY username") if g.user["role"] == "admin" else [])


@app.post("/vps/<int:vid>/password")
@login_required
def reveal_password(vid):
    v = get_vps(vid, usable=True)
    try:
        return jsonify(password=fernet.decrypt(v["console_pass"].encode()).decode())
    except InvalidToken:
        return jsonify(password="(unreadable - reset the password)")


@app.post("/vps/<int:vid>/power/<action>")
@login_required
def power(vid, action):
    if action not in ("start", "stop", "restart", "kill"):
        abort(404)
    v = get_vps(vid, usable=True)
    if v["suspended"]:
        flash("Unsuspend this VPS before changing its power state.", "warning")
        return back()
    if not claim(vid, "working"):
        flash("Another task is running on this VPS.", "warning")
        return back()
    try:
        if action == "start":
            lxc("start", v["name"])
        elif action == "stop":
            stop_container(v["name"])
        elif action == "kill":
            lxc("stop", v["name"], "--force")
        else:
            lxc("restart", v["name"], "--force")
    finally:
        release(vid)
    log(f"{action} VPS {v['name']}")
    flash(f"{action.title()} completed for {v['name']}.", "success")
    return back()


@app.post("/vps/<int:vid>/reinstall")
@login_required
def reinstall(vid):
    v = get_vps(vid, usable=True)
    if g.user["role"] != "admin" and settings()["allow_reinstall"] != "1":
        abort(403, "Reinstall is disabled by the administrator.")
    choice = dict((image, label) for label, image in os_templates())
    image = request.form.get("image")
    if image not in choice or request.form.get("confirm") != v["name"]:
        flash("Choose an OS and type the VPS name exactly to confirm.", "danger")
        return back()
    if not claim(vid, "reinstalling"):
        flash("Another task is running on this VPS.", "warning")
        return back()
    ex("UPDATE vps SET image=?, os_name=?, console_pass=? WHERE id=?",
       (image, choice[image], fernet.encrypt(gen_password().encode()).decode(), vid))
    threading.Thread(target=provision, args=(vid, True), daemon=True).start()
    log(f"Reinstalled VPS {v['name']} with {choice[image]}")
    flash("Reinstall started. A new console password was generated.", "info")
    return back()


@app.post("/vps/<int:vid>/reset-password")
@login_required
def reset_password(vid):
    v = get_vps(vid, usable=True)
    if not claim(vid, "working"):
        flash("Another task is running.", "warning")
        return back()
    try:
        password = gen_password()
        set_root_password(v["name"], password)
        ex("UPDATE vps SET console_pass=? WHERE id=?", (fernet.encrypt(password.encode()).decode(), vid))
    finally:
        release(vid)
    log(f"Reset console password for {v['name']}")
    flash("Console password reset.", "success")
    return back()


@app.post("/vps/<int:vid>/label")
@login_required
def set_label(vid):
    get_vps(vid)
    ex("UPDATE vps SET label=? WHERE id=?", (request.form.get("label", "").strip()[:50], vid))
    flash("Label updated.", "success")
    return back()


@app.post("/vps/<int:vid>/snapshot/<op>")
@login_required
def snapshot(vid, op):
    v = get_vps(vid, usable=True)
    snap = request.form.get("snap", "").strip()
    if op not in ("create", "restore", "delete") or not SNAP_RE.match(snap):
        abort(400, "Invalid snapshot name (letters, numbers, - and _).")
    if not claim(vid, "working"):
        flash("Another task is running.", "warning")
        return back()
    name = v["name"]
    try:
        if op == "create":
            existing = json.loads(lxc("query", f"/1.0/instances/{name}/snapshots"))
            if len(existing) >= int(settings()["max_snapshots"]):
                flash("Snapshot limit reached.", "warning")
                return back()
            lxc(*(["snapshot", "create", name, snap] if IS_INCUS else ["snapshot", name, snap]), timeout=600)
        elif op == "restore":
            lxc(*(["snapshot", "restore", name, snap] if IS_INCUS else ["restore", name, snap]), timeout=600)
            # Snapshots restore old devices and passwords, so re-apply current ones
            set_current_forwards(v)
            if live_state(True).get(name, {}).get("status") == "running":
                set_root_password(name, fernet.decrypt(v["console_pass"].encode()).decode())
            if v["suspended"]:
                stop_container(name)
        else:
            lxc(*(["snapshot", "delete", name, snap] if IS_INCUS else ["delete", f"{name}/{snap}"]))
    finally:
        release(vid)
    log(f"Snapshot {op} '{snap}' on {name}")
    flash(f"Snapshot {op} completed.", "success")
    return back()


def set_current_forwards(v):
    """Make the container's proxy devices match the database."""
    devices = lxc("config", "device", "list", v["name"]).split()
    for d in devices:
        if d.startswith("pf-"):
            lxc("config", "device", "remove", v["name"], d)
    for f in q("SELECT * FROM forwards WHERE vps_id=?", (v["id"],)):
        add_proxy(v["name"], f)


_port_lock = threading.Lock()


def port_free(port, proto):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as s:
        try:
            s.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


@app.post("/vps/<int:vid>/forward")
@login_required
def add_forward(vid):
    v = get_vps(vid, usable=True)
    proto = request.form.get("proto")
    cport = form_int("container_port", 1, 65535)
    if proto not in ("tcp", "udp"):
        abort(400)
    cfg = settings()
    if not claim(vid, "working"):
        flash("Another task is running.", "warning")
        return back()
    try:
        with _port_lock:
            count = q("SELECT COUNT(*) c FROM forwards WHERE vps_id=?", (vid,), one=True)["c"]
            if count >= int(cfg["max_forwards"]):
                flash("Port forward limit reached.", "warning")
                return back()
            used = {r["host_port"] for r in q("SELECT host_port FROM forwards WHERE proto=?", (proto,))}
            hport = next((p for p in range(int(cfg["port_start"]), int(cfg["port_end"]) + 1)
                          if p not in used and p != PORT and port_free(p, proto)), None)
            if not hport:
                flash("No free ports available.", "danger")
                return back()
            add_proxy(v["name"], {"proto": proto, "host_port": hport, "container_port": cport})
            ex("INSERT INTO forwards(vps_id,proto,host_port,container_port) VALUES(?,?,?,?)",
               (vid, proto, hport, cport))
    finally:
        release(vid)
    log(f"Forwarded {proto}/{hport} to {v['name']}:{cport}")
    flash(f"Host port {hport} now forwards to port {cport}.", "success")
    return back()


@app.post("/vps/<int:vid>/forward/<int:fid>/delete")
@login_required
def delete_forward(vid, fid):
    v = get_vps(vid, usable=True)
    f = q("SELECT * FROM forwards WHERE id=? AND vps_id=?", (fid, vid), one=True)
    if not f:
        abort(404)
    if not claim(vid, "working"):
        flash("Another task is running.", "warning")
        return back()
    try:
        lxc("config", "device", "remove", v["name"], f"pf-{f['proto']}-{f['host_port']}")
        ex("DELETE FROM forwards WHERE id=?", (fid,))
    finally:
        release(vid)
    flash("Port forward removed.", "success")
    return back()


# ───────────────────────── Console ─────────────────────────
@app.route("/vps/<int:vid>/console")
@login_required
def console(vid):
    return render_template("console.html", v=vps_view(get_vps(vid, usable=True)))


def console_allowed(vid, uid, ver):
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True)
    v = q("SELECT * FROM vps WHERE id=?", (vid,), one=True)
    if not u or not v or not u["active"] or u["session_ver"] != ver:
        return False
    if u["role"] == "admin":
        return True
    return (v["owner_id"] == uid and not v["suspended"] and settings()["maintenance"] != "1"
            and not (v["expires"] and v["expires"] < now()))


def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


@sock.route("/ws/console/<int:vid>")
def console_socket(ws, vid):
    origin = urlparse(request.headers.get("Origin", "")).netloc
    if not g.user or origin != request.host or not console_allowed(vid, g.user["id"], g.user["session_ver"]):
        ws.close()
        return
    uid, ver = g.user["id"], g.user["session_ver"]
    name = q("SELECT name FROM vps WHERE id=?", (vid,), one=True)["name"]
    log(f"Opened console on {name}")
    master, slave = pty.openpty()
    set_winsize(master, 30, 100)
    proc = None
    try:
        # 'login' makes the container itself verify the username and password
        proc = subprocess.Popen(
            [LXC, "exec", name, "-t", "--env", "TERM=xterm-256color", "--", "login"],
            stdin=slave, stdout=slave, stderr=slave, start_new_session=True, close_fds=True)
        os.close(slave)
        slave = None

        def pump():
            try:
                while True:
                    data = os.read(master, 4096)
                    if not data:
                        break
                    ws.send(data)
            except Exception:
                pass
            try:
                ws.close()
            except Exception:
                pass

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        last_input = last_check = time.time()
        while reader.is_alive():
            msg = ws.receive(timeout=2)
            if time.time() - last_check > 5:
                last_check = time.time()
                if not console_allowed(vid, uid, ver) or time.time() - last_input > 1800:
                    break
            if msg is None:
                continue
            try:
                m = json.loads(msg)
                if m["type"] == "input":
                    last_input = time.time()
                    data = m["data"].encode()
                    while data:
                        data = data[os.write(master, data):]
                elif m["type"] == "resize":
                    set_winsize(master, max(5, min(200, int(m["rows"]))), max(20, min(400, int(m["cols"]))))
                    os.killpg(proc.pid, signal.SIGWINCH)
            except (ValueError, KeyError, TypeError):
                continue
    finally:
        if proc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        if slave is not None:
            os.close(slave)
        os.close(master)


# ───────────────────────── Notifications & profile ─────────────────────────
@app.route("/notifications")
@login_required
def notifications():
    notes = q("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 100", (g.user["id"],))
    return render_template("notifications.html", notes=notes)


@app.post("/notifications/<op>")
@login_required
def notification_action(op):
    if op == "read":
        ex("UPDATE notifications SET seen=1 WHERE user_id=?", (g.user["id"],))
    elif op == "clear":
        ex("DELETE FROM notifications WHERE user_id=?", (g.user["id"],))
    elif op == "broadcast" and g.user["role"] == "admin":
        title = request.form.get("title", "").strip()[:80]
        message = request.form.get("message", "").strip()[:500]
        if title and message:
            for u in q("SELECT id FROM users WHERE active=1"):
                notify(u["id"], title, message, "info")
            log(f"Broadcast: {title}")
            flash("Notification sent to all users.", "success")
    else:
        abort(404)
    return redirect(url_for("notifications"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        if request.form.get("form") == "password":
            new = request.form.get("new", "")
            if not check_password_hash(g.user["password"], request.form.get("current", "")):
                flash("Current password is incorrect.", "danger")
            elif len(new) < 8 or new != request.form.get("confirm"):
                flash("New passwords must match and be at least 8 characters.", "danger")
            else:
                ex("UPDATE users SET password=?, session_ver=session_ver+1 WHERE id=?",
                   (generate_password_hash(new), g.user["id"]))
                session["ver"] = g.user["session_ver"] + 1
                log("Changed password")
                flash("Password changed. Other sessions were signed out.", "success")
        else:
            ex("UPDATE users SET email=? WHERE id=?",
               (request.form.get("email", "").strip()[:120], g.user["id"]))
            flash("Profile saved.", "success")
        return redirect(url_for("profile"))
    rows = q("SELECT * FROM activity WHERE user_id=? ORDER BY id DESC LIMIT 20", (g.user["id"],))
    return render_template("profile.html", rows=rows)


# ───────────────────────── Admin ─────────────────────────
@app.route("/admin")
@admin_required
def admin_dashboard():
    mem, disk = psutil.virtual_memory(), psutil.disk_usage("/")
    host = {"cpu": psutil.cpu_percent(0.2), "cores": psutil.cpu_count(), "mem": mem.percent,
            "mem_total": mem.total, "disk": disk.percent, "disk_total": disk.total}
    servers = my_vps(True)
    return render_template("admin_dashboard.html", host=host, servers=servers, lxc_ok=_cache["ok"],
                           user_count=q("SELECT COUNT(*) c FROM users", one=True)["c"],
                           users=q("SELECT id,username FROM users WHERE active=1 ORDER BY username"),
                           templates_os=os_templates())


@app.route("/admin/vps")
@admin_required
def admin_vps():
    return render_template("vps_list.html", servers=my_vps(True), admin_view=True)


@app.post("/admin/vps/create")
@admin_required
def create_vps():
    name = request.form.get("name", "").strip().lower()
    choice = dict((image, label) for label, image in os_templates())
    image = request.form.get("image")
    owner = q("SELECT id FROM users WHERE id=?", (request.form.get("owner"),), one=True)
    cpu = form_int("cpu", 1, 128)
    ram = form_int("ram", 128, 1048576)
    disk = form_int("disk", 1, 10000)
    days = form_int("days", 0, 3650)
    if not NAME_RE.match(name) or name.endswith("-rebuild") or image not in choice or not owner:
        flash("Invalid name, OS or owner. Names use letters, numbers and hyphens.", "danger")
        return back("admin_dashboard")
    if name in live_state(True) or q("SELECT 1 FROM vps WHERE name=?", (name,), one=True):
        flash("That name is already in use.", "danger")
        return back("admin_dashboard")
    try:
        vid, _ = ex("""INSERT INTO vps(name,owner_id,os_name,image,cpu,ram,disk,console_pass,
                    expires,task,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (name, owner["id"], choice[image], image, cpu, ram, disk,
                     fernet.encrypt(gen_password().encode()).decode(),
                     later(days) if days else None, "provisioning", now()))
    except sqlite3.IntegrityError:
        flash("That name is already in use.", "danger")
        return back("admin_dashboard")
    threading.Thread(target=provision, args=(vid,), daemon=True).start()
    log(f"Created VPS {name}")
    flash(f"{name} is being provisioned. The first image download can take a few minutes.", "info")
    return redirect(url_for("vps_detail", vid=vid))


@app.post("/admin/vps/<int:vid>/<op>")
@admin_required
def admin_vps_action(vid, op):
    v = get_vps(vid)
    if op not in ("suspend", "unsuspend", "delete", "expiry", "resize", "owner"):
        abort(404)
    if not claim(vid, "working"):
        flash("Another task is running on this VPS.", "warning")
        return back("admin_vps")
    name = v["name"]
    try:
        if op == "suspend":
            suspend_vps(v, request.form.get("reason", "").strip()[:200] or "Suspended by administrator")
        elif op == "unsuspend":
            if v["expires"] and v["expires"] < now():
                flash("This VPS is expired. Extend it first.", "warning")
                return back("admin_vps")
            ex("UPDATE vps SET suspended=0, suspend_reason='' WHERE id=?", (vid,))
            notify(v["owner_id"], "VPS unsuspended", f"{name} is available again.", "success")
        elif op == "expiry":
            days = form_int("days", 0, 3650)
            start = max(v["expires"] or now(), now())
            expires = None
            if days:
                expires = (datetime.strptime(start, "%Y-%m-%d %H:%M:%S")
                           + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            ex("UPDATE vps SET expires=?, warned=0 WHERE id=?", (expires, vid))
            notify(v["owner_id"], "Expiry updated", f"{name}: {expires or 'never expires'}")
        elif op == "resize":
            cpu, ram = form_int("cpu", 1, 128), form_int("ram", 128, 1048576)
            disk = form_int("disk", v["disk"], 10000)  # disks can only grow
            lxc("config", "set", name, f"limits.cpu={cpu}")
            lxc("config", "set", name, f"limits.memory={ram}MiB")
            if disk != v["disk"]:
                lxc("config", "device", "set", name, "root", f"size={disk}GiB")
            ex("UPDATE vps SET cpu=?, ram=?, disk=? WHERE id=?", (cpu, ram, disk, vid))
        elif op == "owner":
            u = q("SELECT * FROM users WHERE id=?", (request.form.get("owner"),), one=True)
            if not u:
                abort(400, "Unknown user")
            password = gen_password()
            # Rotate the password so the previous owner cannot keep using it
            if live_state(True).get(name, {}).get("status") != "running":
                flash("Start the VPS before transferring it, so its password can be rotated.", "warning")
                return back("admin_vps")
            set_root_password(name, password)
            ex("UPDATE vps SET owner_id=?, console_pass=? WHERE id=?",
               (u["id"], fernet.encrypt(password.encode()).decode(), vid))
            notify(u["id"], "VPS assigned", f"{name} was assigned to you.", "success")
        else:
            if name in live_state(True):
                lxc("delete", name, "--force", timeout=300)
            elif not _cache["ok"]:
                raise LXCError("LXC is unreachable; nothing was deleted")
            ex("DELETE FROM vps WHERE id=?", (vid,))
            notify(v["owner_id"], "VPS deleted", f"{name} was deleted.", "warning")
    finally:
        release(vid)
    log(f"Admin {op} on {name}")
    flash(f"{op.title()} completed for {name}.", "success")
    return redirect(url_for("admin_vps")) if op == "delete" else back("admin_vps")


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():
    if request.method == "POST":
        op = request.form.get("op")
        uid = request.form.get("id", type=int)
        name = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()[:120]
        role = "admin" if request.form.get("role") == "admin" else "user"
        active = 1 if request.form.get("active") else 0
        try:
            if op == "create":
                if not USER_RE.match(name) or len(password) < 8:
                    flash("Username needs 3-32 characters, password at least 8.", "danger")
                else:
                    ex("INSERT INTO users(username,email,password,role,created) VALUES(?,?,?,?,?)",
                       (name, email, generate_password_hash(password), role, now()))
                    log(f"Created user {name}")
                    flash("User created.", "success")
            elif op == "update":
                if uid == g.user["id"]:
                    role, active = "admin", 1  # never lock yourself out
                if not USER_RE.match(name) or (password and len(password) < 8):
                    flash("Invalid username or password too short.", "danger")
                else:
                    ex("UPDATE users SET username=?,email=?,role=?,active=? WHERE id=?",
                       (name, email, role, active, uid))
                    if password:
                        ex("UPDATE users SET password=?, session_ver=session_ver+1 WHERE id=?",
                           (generate_password_hash(password), uid))
                        if uid == g.user["id"]:
                            session["ver"] = g.user["session_ver"] + 1
                    log(f"Updated user {name}")
                    flash("User updated.", "success")
            elif op == "delete":
                if uid == g.user["id"]:
                    flash("You cannot delete yourself.", "danger")
                elif q("SELECT 1 FROM vps WHERE owner_id=?", (uid,), one=True):
                    flash("Delete or transfer this user's VPS first.", "warning")
                else:
                    ex("DELETE FROM users WHERE id=?", (uid,))
                    log(f"Deleted user #{uid}")
                    flash("User deleted.", "success")
        except sqlite3.IntegrityError:
            flash("That username already exists.", "danger")
        return redirect(url_for("admin_users"))
    users = q("""SELECT users.*, COUNT(vps.id) vps_count FROM users
                 LEFT JOIN vps ON vps.owner_id=users.id GROUP BY users.id ORDER BY users.id""")
    return render_template("admin_users.html", users=users)


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        f = request.form
        values = {
            "panel_name": f.get("panel_name", "").strip()[:40] or "NVM Panel",
            "announcement": f.get("announcement", "").strip()[:300],
            "maintenance": "1" if f.get("maintenance") else "0",
            "allow_reinstall": "1" if f.get("allow_reinstall") else "0",
            "overlay": str(form_int("overlay", 0, 95)),
            "max_snapshots": str(form_int("max_snapshots", 0, 50)),
            "max_forwards": str(form_int("max_forwards", 0, 50)),
            "port_start": str(form_int("port_start", 1024, 65535)),
            "port_end": str(form_int("port_end", 1024, 65535)),
            "os_templates": f.get("os_templates", "").replace("\r", "")[:4000],
        }
        if re.match(r"^#[0-9a-fA-F]{6}$", f.get("accent", "")):
            values["accent"] = f["accent"]
        for key in ("logo_url", "background_url"):
            url = f.get(key, "").strip()
            if url and not url.startswith(("https://", "http://", "/static/")):
                flash(f"{key} must be an http(s) URL.", "danger")
            else:
                values[key] = url
        for k, v in values.items():
            ex("UPDATE settings SET value=? WHERE key=?", (v, k))
        log("Updated panel settings")
        flash("Settings saved.", "success")
        return redirect(url_for("admin_settings"))
    return render_template("settings.html")


@app.route("/admin/activity")
@admin_required
def admin_activity():
    return render_template("activity.html", rows=q("SELECT * FROM activity ORDER BY id DESC LIMIT 300"))


init_db()
threading.Thread(target=expiry_worker, daemon=True).start()

if __name__ == "__main__":
    app.run(host=os.environ.get("NVM_HOST", "127.0.0.1"), port=PORT, threaded=True)