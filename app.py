import hmac
import json
import os
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from jinja2 import DictLoader
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__, static_folder=None)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

SECRET_KEY = os.environ.get("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    # Without a strong key nothing can be served: fail closed.
    SECRET_KEY = None
app.config.update(
    SECRET_KEY=SECRET_KEY or secrets.token_hex(32),
    SESSION_COOKIE_NAME="__Host-sh",
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=4096,
    JSON_AS_ASCII=False,
)

ph = PasswordHasher()  # argon2id
ADMIN_USER = os.environ.get("ADMIN_USER", "")
ADMIN_HASH = os.environ.get("ADMIN_HASH", "")
SETUP_TOKEN = os.environ.get("SETUP_TOKEN", "")
# A dummy hash so a wrong username costs the same time as a wrong password.
DUMMY_HASH = ph.hash(secrets.token_hex(16))


def load_data():
    raw = os.environ.get("SITE_DATA", "{}")
    if raw.startswith("gz1:"):
        import base64
        import zlib
        raw = zlib.decompress(base64.b64decode(raw[4:])).decode("utf-8")
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


# ---- rate limiting (per client IP, in memory) ----
FAILS = defaultdict(deque)
LOCKED = {}
GLOBAL_FAILS = deque()
WINDOW = 15 * 60
MAX_FAILS = 5
LOCK_SECONDS = 15 * 60
GLOBAL_MAX = 40  # per hour, all clients


def _now():
    return time.time()


def is_locked(ip):
    until = LOCKED.get(ip, 0)
    if until > _now():
        return True
    LOCKED.pop(ip, None)
    return False


def record_fail(ip):
    now = _now()
    q = FAILS[ip]
    q.append(now)
    while q and q[0] < now - WINDOW:
        q.popleft()
    GLOBAL_FAILS.append(now)
    while GLOBAL_FAILS and GLOBAL_FAILS[0] < now - 3600:
        GLOBAL_FAILS.popleft()
    if len(q) >= MAX_FAILS:
        LOCKED[ip] = now + LOCK_SECONDS
        q.clear()
    # Keep memory bounded.
    if len(FAILS) > 5000:
        FAILS.clear()


def globally_throttled():
    now = _now()
    while GLOBAL_FAILS and GLOBAL_FAILS[0] < now - 3600:
        GLOBAL_FAILS.popleft()
    return len(GLOBAL_FAILS) >= GLOBAL_MAX


# ---- CSRF ----
def csrf_token():
    tok = session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["csrf"] = tok
    return tok


def check_csrf():
    sent = request.form.get("csrf", "")
    good = session.get("csrf", "")
    if not good or not hmac.compare_digest(sent.encode(), good.encode()):
        abort(400)


app.jinja_env.globals["csrf_token"] = csrf_token


# ---- security headers ----
@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers.pop("Server", None)
    return resp


@app.before_request
def require_https():
    if request.headers.get("X-Forwarded-Proto", "https") != "https" and request.path != "/healthz":
        return redirect(request.url.replace("http://", "https://", 1), 301)


def authed():
    return bool(ADMIN_HASH) and session.get("u") == "ok" and session.get("exp", 0) > _now()


def login_required(fn):
    from functools import wraps

    @wraps(fn)
    def wrapper(*a, **kw):
        if not authed():
            return redirect(url_for("login"))
        return fn(*a, **kw)

    return wrapper


# ---- routes ----
@app.get("/healthz")
def healthz():
    return "ok", 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.get("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /\n", 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if not ADMIN_HASH:
        return redirect(url_for("setup"))
    if authed():
        return redirect(url_for("home"))
    error = None
    if request.method == "POST":
        check_csrf()
        ip = request.remote_addr or "?"
        if is_locked(ip) or globally_throttled():
            return render_template("login.html", error="محاولات كتير. جرّب بعد 15 دقيقة."), 429
        user = request.form.get("username", "")[:64]
        pw = request.form.get("password", "")[:256]
        user_ok = hmac.compare_digest(user.encode(), ADMIN_USER.encode())
        try:
            ph.verify(ADMIN_HASH if user_ok else DUMMY_HASH, pw)
            pass_ok = user_ok
        except (VerifyMismatchError, InvalidHashError):
            pass_ok = False
        if pass_ok:
            session.clear()
            session.permanent = True
            session["u"] = "ok"
            session["exp"] = _now() + 8 * 3600
            csrf_token()
            return redirect(url_for("home"))
        record_fail(ip)
        error = "اليوزر أو الباسورد غلط."
    return render_template("login.html", error=error)


@app.post("/logout")
def logout():
    check_csrf()
    session.clear()
    return redirect(url_for("login"))


@app.route("/setup", methods=["GET", "POST"])
def setup():
    # One-time hash generator. Dead once ADMIN_HASH exists or no SETUP_TOKEN is set.
    if ADMIN_HASH or not SETUP_TOKEN:
        abort(404)
    ip = request.remote_addr or "?"
    if is_locked(ip):
        abort(429)
    out = None
    if request.method == "POST":
        check_csrf()
        tok = request.form.get("token", "")[:128]
        pw = request.form.get("password", "")[:256]
        if not hmac.compare_digest(tok.encode(), SETUP_TOKEN.encode()):
            record_fail(ip)
            abort(403)
        if len(pw) < 10:
            return render_template("setup.html", msg="الباسورد لازم يكون 10 حروف على الأقل."), 400
        out = ph.hash(pw)
    return render_template("setup.html", hash=out)


def section(key):
    return load_data().get(key, [])


def live_for(p, done):
    """Latest log entry that mentions this project, so a project's status is driven by the log."""
    keys = [str(k) for k in (p.get("match") or []) if k]
    if not keys:
        return ""
    for e in done:
        t = str(e.get("text", ""))
        pos = -1
        for k in keys:
            i = t.find(k)
            if i >= 0 and (pos < 0 or i < pos):
                pos = i
        if pos >= 0:
            start = max(0, pos - 60)
            end = min(len(t), pos + 160)
            snip = ("\u2026" if start > 0 else "") + t[start:end] + ("\u2026" if end < len(t) else "")
            return "%s \u00b7 %s" % (e.get("ts", ""), snip)
    return ""


def data_rev(d=None):
    """Short fingerprint of the data stamps: the page reloads only when this changes."""
    import hashlib
    u = (d if isinstance(d, dict) else load_data()).get("updated", {})
    if not isinstance(u, dict):
        u = {}
    blob = json.dumps(u, sort_keys=True, ensure_ascii=False)
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()[:10]


@app.context_processor
def inject_updated():
    d = load_data()
    u = d.get("updated", {})
    return {"updated": u if isinstance(u, dict) else {}, "rev": data_rev(d)}


@app.get("/")
@login_required
def home():
    return redirect(url_for("overview"))


def _todo_items():
    try:
        v = json.loads(os.environ.get("TODO_DATA", "[]"))
        return [i for i in v if isinstance(i, dict)] if isinstance(v, list) else []
    except ValueError:
        return []


@app.get("/todo")
@login_required
def todo_page():
    today = datetime.now(CAIRO).date()
    groups = []
    for gname in ("عاجل", "هذا الأسبوع", "واقف عليك من غير ميعاد"):
        items = []
        for n, i in enumerate(x for x in _todo_items() if x.get("group") == gname):
            q = dict(i)
            q["left"] = None
            if q.get("deadline"):
                try:
                    q["left"] = (datetime.strptime(q["deadline"], "%Y-%m-%d").date() - today).days
                except ValueError:
                    pass
            items.append(q)
        groups.append((gname, items))
    total = sum(len(i) for _, i in groups)
    return render_template("todo.html", page="todo", groups=groups, total=total)


TODO_JS = """(function(){var K='todo-done-v1';
function g(){try{return JSON.parse(localStorage.getItem(K)||'[]')}catch(e){return[]}}
function s(a){try{localStorage.setItem(K,JSON.stringify(a))}catch(e){}}
function paint(){var d=g(),cards=document.querySelectorAll('.tcard'),dn=document.getElementById('tdone'),left=0;
cards.forEach(function(c){var on=d.indexOf(c.dataset.id)>-1,b=c.querySelector('.tbtn');
var home=document.getElementById('tl-'+c.dataset.g);(on?dn:home).appendChild(c);
c.classList.toggle('isdone',on);b.textContent=on?'رجّعه':'تم';if(!on)left++;});
document.querySelectorAll('.tgroup').forEach(function(sec){var n=sec.querySelectorAll('.tcard').length;sec.hidden=(n===0);
var c=sec.querySelector('.tcount');if(c)c.textContent=n;});
var dd=document.getElementById('tdetails');var m=dn.querySelectorAll('.tcard').length;dd.hidden=(m===0);
document.getElementById('tdn').textContent=m;
document.getElementById('tleft').textContent=left;
document.getElementById('tempty').hidden=(left!==0||cards.length===0);}
document.addEventListener('click',function(e){var b=e.target.closest('.tbtn');if(!b)return;
var id=b.closest('.tcard').dataset.id,d=g(),i=d.indexOf(id);if(i>-1)d.splice(i,1);else d.push(id);s(d);paint();});
paint();})();"""


@app.get("/todo.js")
def todo_js():
    return TODO_JS, 200, {"Content-Type": "application/javascript; charset=utf-8"}


@app.get("/overview")
@login_required
def overview():
    d = load_data()
    done = sorted(d.get("done", []), key=lambda x: str(x.get("ts", "")), reverse=True)
    stats = [
        (len(d.get("projects", [])), "مشاريع", "projects"),
        (len(done), "اتنفّذ", "log"),
        (len(d.get("recurring", [])), "مهام دورية", "recurring"),
        (len(d.get("accounts", [])), "حسابات", "accounts"),
        (len(d.get("needs", [])), "محتاجين منك", "needs"),
        (sum(1 for r in req_view(d=d) if r.get("state") == "open" and not r.get("reply")), "طلبات مستنية", "requests_page"),
    ]
    pulse = []
    for idx, pr in enumerate(d.get("projects", [])):
        if not isinstance(pr, dict):
            continue
        pulse.append(
            {
                "idx": idx,
                "name": pr.get("name", ""),
                "value": pr.get("value", ""),
                "updated": pr.get("updated", ""),
                "live": live_for(pr, done),
            }
        )
    return render_template("home.html", page="home", stats=stats, recent=done[:5], pulse=pulse, newest=done[0] if done else {})


# ---- change requests ----
# The private GitHub repo is the durable store: a restart can no longer lose a request.
# In-process memory is only an overlay for the seconds right after a submit, or a GitHub outage.
REQUESTS = deque(maxlen=200)
REQ_TIMES = deque()
GH_CACHE = {"at": 0.0, "items": None}
REQ_ID = re.compile(r"(r\d+)")
try:
    from zoneinfo import ZoneInfo
    CAIRO = ZoneInfo("Africa/Cairo")
except Exception:  # pragma: no cover
    from datetime import timezone
    CAIRO = timezone(timedelta(hours=2))


def _cairo_ts(iso):
    try:
        from datetime import timezone
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(CAIRO).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def gh_ready():
    tok = os.environ.get("GH_TOKEN", "")
    repo = os.environ.get("GH_REPO", "")
    if tok and repo and "/" in repo:
        return tok, repo
    return "", ""


def gh_issues():
    """Every request issue, newest first. None means the read failed (memory fallback)."""
    tok, repo = gh_ready()
    if not tok:
        app.logger.error("requests: GH_TOKEN/GH_REPO missing, serving memory only")
        return None
    if GH_CACHE["items"] is not None and _now() - GH_CACHE["at"] < 30:
        return GH_CACHE["items"]
    import urllib.request
    url = "https://api.github.com/repos/%s/issues?state=all&per_page=60&sort=created&direction=desc" % repo
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json", "User-Agent": "saad-hub"})
    try:
        raw = json.loads(urllib.request.urlopen(req, timeout=5).read().decode("utf-8"))
    except Exception as e:
        app.logger.error("requests: GitHub read failed: %r", e)
        return None
    items = []
    for it in (raw if isinstance(raw, list) else []):
        if it.get("pull_request"):
            continue
        m = REQ_ID.search(it.get("title") or "")
        if not m:
            continue
        body = it.get("body") or ""
        lines = body.split("\n")
        proj = ""
        text = body.strip()
        if lines and lines[0].startswith("المشروع:"):
            proj = lines[0].split(":", 1)[1].strip()
            proj = "" if proj == "-" else proj
            text = "\n".join(lines[1:]).strip()
        items.append({"id": m.group(1), "ts": _cairo_ts(it.get("created_at") or ""), "text": text,
                      "project": proj, "state": it.get("state") or "open", "num": it.get("number")})
    GH_CACHE["items"] = items
    GH_CACHE["at"] = _now()
    return items


def mirror_issue(r):
    """Create the durable issue. Never silent: a failure is logged and shown to him."""
    tok, repo = gh_ready()
    if not tok:
        app.logger.error("requests: cannot mirror %s, GH_TOKEN/GH_REPO missing", r["id"])
        return False
    import urllib.request
    body = json.dumps({"title": "طلب " + r["id"], "body": "المشروع: %s\n\n%s" % (r.get("project") or "-", r["text"])}).encode()
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/issues" % repo, data=body, method="POST",
        headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "saad-hub"})
    try:
        urllib.request.urlopen(req, timeout=8).read()
    except Exception as e:
        app.logger.error("requests: mirror failed for %s: %r", r["id"], e)
        return False
    GH_CACHE["at"] = 0.0
    return True


def reply_for(r, d=None):
    d = d if d is not None else load_data()
    rep = d.get("replies", {})
    v = rep.get(r["id"]) if isinstance(rep, dict) else None
    return v if isinstance(v, str) else ""


def req_view(project=None, d=None):
    d = d if d is not None else load_data()
    items = gh_issues()
    out = []
    seen = set()
    for it in (items or []):
        reply = reply_for(it, d)
        if it.get("state") != "open" and not reply:
            continue  # closed with no reply kept here: not his to see
        if project is not None and it.get("project") != project:
            continue
        out.append(dict(it, reply=reply))
        seen.add(it["id"])
    for r in reversed(REQUESTS):
        if r["id"] in seen:
            continue
        if project is not None and r.get("project") != project:
            continue
        out.append({"id": r["id"], "ts": r.get("ts", ""), "text": r.get("text", ""),
                    "project": r.get("project") or "", "state": "open", "reply": reply_for(r, d)})
    out.sort(key=lambda x: str(x.get("ts", "")), reverse=True)
    return out


@app.route("/requests", methods=["GET", "POST"])
@login_required
def requests_page():
    if request.method == "POST":
        check_csrf()
        text = " ".join(request.form.get("text", "").split())[:500]
        proj = request.form.get("project", "")[:120]
        now = _now()
        while REQ_TIMES and REQ_TIMES[0] < now - 3600:
            REQ_TIMES.popleft()
        if text and len(REQ_TIMES) < 30:
            REQ_TIMES.append(now)
            r = {"id": "r%d" % int(now), "ts": datetime.now(CAIRO).strftime("%Y-%m-%d %H:%M"), "text": text, "project": proj}
            REQUESTS.append(r)
            if not mirror_issue(r):
                return render_template("requests.html", page="requests", items=req_view(),
                                       err="الطلب ماتسجلش في المخزن الدايم، فمش هضمن إنه يوصلني. جرّب تبعته تاني."), 503
        return redirect(request.referrer and request.referrer.startswith(request.host_url) and request.referrer or url_for("requests_page"), 303)
    return render_template("requests.html", page="requests", items=req_view())


@app.get("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()[:60]
    hits = []
    if q:
        ql = q.lower()
        d = load_data()
        labels = {"accounts": ("الحسابات", "accounts"), "recurring": ("دوري", "recurring"), "done": ("السجل", "log"), "projects": ("مشروع", "projects"), "needs": ("محتاجين منك", "needs")}
        for key, (lab, ep) in labels.items():
            for i, it in enumerate(d.get(key, [])):
                if not isinstance(it, dict):
                    continue
                blob = json.dumps(it, ensure_ascii=False).lower()
                if ql in blob:
                    title = it.get("name") or it.get("service") or it.get("text") or ""
                    text = it.get("detail") or (it.get("text") if it.get("name") else "") or ""
                    url = url_for("project", idx=i) if key == "projects" else url_for(ep)
                    hits.append((lab, str(title)[:140], str(text)[:200], url))
                    if len(hits) >= 40:
                        break
    return render_template("search.html", page="", q=q, hits=hits)


@app.get("/accounts")
@login_required
def accounts():
    return render_template("accounts.html", page="accounts", items=section("accounts"))


@app.get("/recurring")
@login_required
def recurring():
    return render_template("recurring.html", page="recurring", items=section("recurring"))


@app.get("/log")
@login_required
def log():
    items = sorted(section("done"), key=lambda x: str(x.get("ts", "")), reverse=True)
    return render_template("log.html", page="log", items=items)


@app.get("/projects")
@login_required
def projects():
    d = load_data()
    done = sorted(d.get("done", []), key=lambda x: str(x.get("ts", "")), reverse=True)
    items = []
    for p in d.get("projects", []):
        q = dict(p) if isinstance(p, dict) else {}
        q["_live"] = live_for(p if isinstance(p, dict) else {}, done)
        items.append(q)
    return render_template("projects.html", page="projects", items=items)


@app.get("/projects/<int:idx>")
@login_required
def project(idx):
    items = section("projects")
    if idx < 0 or idx >= len(items) or not isinstance(items[idx], dict):
        abort(404)
    d = load_data()
    done = sorted(d.get("done", []), key=lambda x: str(x.get("ts", "")), reverse=True)
    p = dict(items[idx])
    p["_live"] = live_for(items[idx], done)
    return render_template("project.html", page="projects", p=p, reqs=req_view(p.get("name")))


@app.get("/needs")
@login_required
def needs():
    return render_template("needs.html", page="needs", items=section("needs"))


LIVE_JS = """(function(){
var body=document.body,rev=body.getAttribute('data-rev')||'',el=document.getElementById('lp');
function hm(){var d=new Date();return ('0'+d.getHours()).slice(-2)+':'+('0'+d.getMinutes()).slice(-2);}
function pending(msg){if(!el)return;el.textContent=msg;el.classList.add('hot');el.onclick=function(){location.reload();};}
function busy(){return /^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement||{}).tagName||'');}
function tick(){
fetch('/api/live',{cache:'no-store',headers:{'Accept':'application/json'},credentials:'same-origin'})
.then(function(r){return r.ok?r.json():null;})
.then(function(j){
 if(!j){if(el){el.textContent='مش قادر أتأكد من التحديث';}return;}
 if(el&&!el.classList.contains('hot')){el.innerHTML='آخر فحص <bdi dir="ltr">'+hm()+'</bdi>'+(j.log?' · آخر تحديث للبيانات <bdi dir="ltr">'+j.log+'</bdi>':'');}
 if(j.rev&&rev&&j.rev!==rev){
   if(busy()){pending('فيه تحديث جديد — دوس هنا');}else{location.reload();}
 }
}).catch(function(){if(el&&!el.classList.contains('hot')){el.textContent='مش قادر أتأكد من التحديث';}});
}
setTimeout(tick,15000);
setInterval(tick,300000);
document.addEventListener('visibilitychange',function(){if(!document.hidden)tick();});
})();"""


@app.get("/live.js")
def live_js():
    return LIVE_JS, 200, {"Content-Type": "application/javascript; charset=utf-8"}


@app.get("/api/live")
@login_required
def api_live():
    """Live state for the auto-refresh: the same values the pages render, plus a revision stamp."""
    d = load_data()
    done = sorted(d.get("done", []), key=lambda x: str(x.get("ts", "")), reverse=True)
    pulse = []
    for idx, p in enumerate(d.get("projects", [])):
        if not isinstance(p, dict):
            continue
        pulse.append(
            {
                "idx": idx,
                "name": p.get("name", ""),
                "value": p.get("value", ""),
                "updated": p.get("updated", ""),
                "live": live_for(p, done),
            }
        )
    now = datetime.now(CAIRO)
    body = {
        "rev": data_rev(d),
        "served": now.strftime("%Y-%m-%d %H:%M"),
        "site": (d.get("updated") or {}).get("site", ""),
        "log": (d.get("updated") or {}).get("log", ""),
        "entries": len(done),
        "latest": done[0] if done else {},
        "pulse": pulse,
        "open_needs": len(d.get("needs", [])),
    }
    return app.response_class(
        json.dumps(body, ensure_ascii=False),
        status=200,
        mimetype="application/json",
        headers={"Cache-Control": "no-store"},
    )


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
def generic(e):
    return "Not found", getattr(e, "code", 404), {"Content-Type": "text/plain; charset=utf-8"}


@app.errorhandler(500)
def err500(e):
    return "Error", 500, {"Content-Type": "text/plain; charset=utf-8"}


import base64, zlib
FONTS = {'400': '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', '700': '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'}


@app.get("/f/<w>.ttf")
def font(w):
    if w not in FONTS:
        abort(404)
    data = zlib.decompress(base64.b64decode(FONTS[w]))
    return data, 200, {"Content-Type": "font/ttf", "Cache-Control": "public, max-age=31536000, immutable"}


TEMPLATES = {'search.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">نتائج البحث</h2>\n<p class="muted">{{ hits|length }} نتيجة لـ "{{ q }}"</p>\n<ul class="rows">{% for sec, title, text, url in hits %}\n<li><a href="{{ url }}"><div class="r"><b>{{ title }}</b><em>{{ sec }}</em></div>{% if text %}<span>{{ text }}</span>{% endif %}</a></li>{% endfor %}</ul>\n{% endblock %}\n', 'accounts.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">الحسابات</h2>\n<p class="muted">أسماء الحسابات واليوزر فقط. الباسوردات في الخزنة ومش هنا.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'accounts\', \'—\') }}</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'log.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">سجل المنفّذ</h2>\n<p class="muted">الأحدث فوق. التوقيت بتوقيت القاهرة.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'log\', \'—\') }}</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'home.html': '{% extends "_layout.html" %}\n{% block content %}\n<div class="hero"><p class="kicker">// DASHBOARD</p><h2>أهلًا يا سعد</h2><p>كل اللي بيشتغل باسمك في مكان واحد. اطلب أي تعديل من صفحة <a class="inl" href="{{ url_for(\'requests_page\') }}">طلبات التعديل</a> أو من جوه أي مشروع.</p></div>\n<p class="muted small">آخر تحديث للبيانات: <bdi dir="ltr">{{ updated.get(\'site\', \'—\') }}</bdi> · السجل: <bdi dir="ltr">{{ updated.get(\'log\', \'—\') }}</bdi></p>\n<div class="stats">\n{% for n, label, ep in stats %}<a class="stat" href="{{ url_for(ep) }}"><b>{{ n }}</b><span>{{ label }}</span></a>{% endfor %}\n</div>\n<h3 class="h3">نبض الشغل دلوقتي</h3>\n<p class="muted small">ده اللي بيحصل في كل مسار دلوقتي وآخر حركة اتسجلت فيه. الأرقام دي من آخر تحديث للبيانات مش تقديرات.</p>\n<ul class="rows">\n{% for p in pulse %}<li><a href="{{ url_for(\'project\', idx=p.idx) }}"><div class="r"><b>{{ p.name }}</b>{% if p.value %}<em>{{ p.value }}</em>{% endif %}</div>{% if p.live %}<span><bdi dir="ltr">{{ p.live.split(\' · \', 1)[0] }}</bdi> · {{ p.live.split(\' · \', 1)[1] }}</span>{% else %}<span>مفيش حركة متسجلة لسه.</span>{% endif %}</a></li>{% endfor %}\n</ul>\n{% if newest %}<p class="muted small">آخر اللي دخل السجل: {{ newest.get(\'ts\') }} — {{ newest.get(\'text\') }}</p>{% endif %}\n<h3 class="h3">آخر اللي اتنفّذ</h3>\n<ul class="rows">\n{% for i in recent %}<li><div class="r"><b>{{ i.get(\'text\') }}</b><em>{{ i.get(\'ts\') }}</em></div></li>{% endfor %}\n</ul>\n<p class="back"><a href="{{ url_for(\'log\') }}">كل السجل ‹</a></p>\n<h3 class="h3">اختصارات</h3>\n<ul class="rows tiles">\n<li><a href="{{ url_for(\'projects\') }}"><b>المشاريع</b><span>تفاصيل كل مشروع وطلب تعديل عليه.</span></a></li>\n<li><a href="{{ url_for(\'requests_page\') }}"><b>طلبات التعديل</b><span>اكتب "عايز ده يتغير" وهيتنفّذ.</span></a></li>\n<li><a href="{{ url_for(\'needs\') }}"><b>محتاجين منك</b><span>خطوات لازم تعملها بنفسك.</span></a></li>\n<li><a href="{{ url_for(\'recurring\') }}"><b>المهام الدورية</b><span>اللي بيتكرر وميعاده.</span></a></li>\n</ul>\n{% endblock %}\n', 'setup.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><h1>إعداد أولي</h1></div>\n{% if hash %}\n<p>الـ hash:</p>\n<pre id="hash" class="pre">{{ hash }}</pre>\n{% else %}\n<form method="post" action="{{ url_for(\'setup\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>token<input name="token" type="password" maxlength="128" required></label>\n<label>password<input name="password" type="password" maxlength="256" required></label>\n{% if msg %}<p class="err">{{ msg }}</p>{% endif %}\n<button type="submit">إنشاء hash</button>\n</form>\n{% endif %}\n{% endblock %}\n', '_reqform.html': '<form method="post" action="{{ url_for(\'requests_page\') }}" class="form wide">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<input type="hidden" name="project" value="{{ proj or \'\' }}">\n<label>{% if proj %}تعليق أو تعديل على: {{ proj }}{% else %}إيه المطلوب؟{% endif %}<textarea name="text" maxlength="500" rows="3" required placeholder="مثلًا: غيّر اسم المشروع / ضيف قسم / شيل ده"></textarea></label>\n<button type="submit">ابعت الطلب</button>\n</form>\n', 'projects.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المشاريع</h2>\n<p class="muted">المشاريع الجارية وحالة كل واحد. دوس على أي مشروع تشوف تفاصيله وروابطه.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'projects\', \'—\') }}</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><a class="proj" href="{{ url_for(\'project\', idx=loop.index0) }}"><div class="r"><b>{{ i.get(\'name\') }}</b>{% if i.get(\'value\') %}<em>{{ i.get(\'value\') }}</em>{% endif %}</div>{% if i.get(\'detail\') %}<span>{{ i.get(\'detail\') }}</span>{% endif %}{% if i.get(\'updated\') %}<span class="live2">آخر تحديث للحالة: {{ i.get(\'updated\') }}</span>{% endif %}{% if i.get(\'_live\') %}<span class="live2">آخر حركة في السجل: {{ i.get(\'_live\') }}</span>{% endif %}<i class="chev" aria-hidden="true">‹</i></a></li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'login.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><p class="kicker">دخول</p><h1>سعد حسن</h1><p>الصفحة دي خاصة.</p></div>\n<form method="post" action="{{ url_for(\'login\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>اليوزر<input name="username" type="text" maxlength="64" required autocomplete="username" autocapitalize="none"></label>\n<label>الباسورد<input name="password" type="password" maxlength="256" required autocomplete="current-password"></label>\n{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}\n<button type="submit">دخول</button>\n</form>\n{% endblock %}\n', 'project.html': '{% extends "_layout.html" %}\n{% block content %}\n<p class="back"><a href="{{ url_for(\'projects\') }}">› كل المشاريع</a></p>\n<div class="hero pj"><div class="r"><h2>{{ p.get(\'name\') }}</h2>{% if p.get(\'value\') %}<em>{{ p.get(\'value\') }}</em>{% endif %}</div>{% if p.get(\'detail\') %}<p>{{ p.get(\'detail\') }}</p>{% endif %}</div>\n{% if p.get(\'updated\') %}<p class="muted small">آخر تحديث للحالة: {{ p.get(\'updated\') }}</p>{% endif %}\n{% if p.get(\'_live\') %}<p class="muted small">آخر حركة في السجل: {{ p.get(\'_live\') }}</p>{% endif %}\n{% if p.get(\'points\') %}\n<h3 class="h3">التفاصيل</h3>\n<ul class="rows">{% for t in p.get(\'points\') %}<li>{{ t }}</li>{% endfor %}</ul>\n{% endif %}\n{% if p.get(\'links\') %}\n<h3 class="h3">الروابط</h3>\n<ul class="rows links">\n{% for l in p.get(\'links\') %}{% if l.get(\'url\',\'\').startswith(\'https://\') %}\n<li><a href="{{ l.get(\'url\') }}" target="_blank" rel="noopener noreferrer"><b>{{ l.get(\'label\') }}</b>{% if l.get(\'note\') %}<span>{{ l.get(\'note\') }}</span>{% endif %}<span class="u">{{ l.get(\'url\')|replace(\'https://\',\'\') }}</span></a></li>\n{% endif %}{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش روابط مباشرة للمشروع ده، التفاصيل فوق.</p>{% endif %}\n<h3 class="h3">تعليق أو تعديل على المشروع</h3>\n{% set proj = p.get(\'name\') %}{% include "_reqform.html" %}\n{% if reqs %}<ul class="rows">{% for r in reqs %}<li><div class="r"><b>{{ r.get(\'text\') }}</b><em>{{ r.get(\'ts\') }}</em></div><span class="tag {{ \'ok\' if r.get(\'reply\') else \'\' }}">{{ \'اتنفّذ\' if r.get(\'reply\') else \'مستني\' }}</span>{% if r.get(\'reply\') %}<span class="reply">{{ r.get(\'reply\') }}</span>{% endif %}</li>{% endfor %}</ul>{% endif %}\n{% endblock %}\n', 'requests.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">طلبات التعديل</h2>\n<p class="muted">اكتب تعليق أو "عايز ده يتغير". بيتسجّل هنا وبيوصلني، وبنفّذه وبرد عليك تحت الطلب. التنفيذ مش لحظي، بيتم في دقائق لساعات. الطلبات محفوظة بره السيرفر، فمش بتضيع لو الموقع اتعمله تحديث.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'requests\', \'—\') }}</p>\n{% if err %}<p class="err">{{ err }}</p>{% endif %}\n{% include "_reqform.html" %}\n<h3 class="h3">طلباتك</h3>\n{% if items %}\n<ul class="rows">{% for r in items %}\n<li><div class="r"><b>{{ r.get(\'text\') }}</b><em>{{ r.get(\'ts\') }}</em></div>\n<span class="tag {{ \'ok\' if r.get(\'reply\') else \'\' }}">{{ \'اتنفّذ\' if r.get(\'reply\') else \'مستني\' }}{% if r.get(\'project\') %} · {{ r.get(\'project\') }}{% endif %}</span>\n{% if r.get(\'reply\') %}<span class="reply">{{ r.get(\'reply\') }}</span>{% endif %}</li>{% endfor %}</ul>\n{% else %}<p class="muted">مفيش طلبات لسه.</p>{% endif %}\n{% endblock %}\n', 'needs.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">محتاجين منك</h2>\n<p class="muted">خطوات مش هقدر أعملها بدالك لأنها محتاجة وشك أو موبايلك.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'needs\', \'—\') }}</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'base.html': '<!doctype html>\n<html lang="ar" dir="rtl">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<meta name="robots" content="noindex, nofollow, noarchive">\n<title>سعد حسن</title>\n<link rel="stylesheet" href="{{ url_for(\'css\') }}">\n</head>\n<body data-rev="{{ rev }}">\n<main class="card">\n{% block body %}{% endblock %}\n</main>\n</body>\n</html>\n', '_layout.html': '{% extends "base.html" %}\n{% block body %}\n<header class="top"><div><p class="kicker">// PERSONAL CONTROL PANEL</p><h1>سعد <span class="gold">حسن</span></h1></div><span class="live"><i></i> ONLINE</span>\n<span class="live2" id="lp">بيانات حيّة · بتتأكد لوحدها كل ٥ دقايق</span></header>\n<nav class="nav">\n{% for key, label, endpoint in [(\'home\',\'الرئيسية\',\'home\'),(\'projects\',\'المشاريع\',\'projects\'),(\'log\',\'سجل المنفّذ\',\'log\'),(\'recurring\',\'المهام الدورية\',\'recurring\'),(\'accounts\',\'الحسابات\',\'accounts\'),(\'needs\',\'محتاجين منك\',\'needs\'),(\'requests\',\'طلبات التعديل\',\'requests_page\')] %}\n<a href="{{ url_for(endpoint) }}"{% if page == key %} aria-current="page"{% endif %}>{{ label }}</a>\n{% endfor %}\n</nav>\n<form method="get" action="{{ url_for(\'search\') }}" class="search"><input name="q" type="search" maxlength="60" placeholder="ابحث في كل حاجة..." value="{{ q or \'\' }}" aria-label="بحث"><button type="submit">بحث</button></form>\n{% block content %}{% endblock %}\n<script src="/live.js" defer></script>\n<form method="post" action="{{ url_for(\'logout\') }}" class="logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button type="submit" class="ghost">خروج</button></form>\n{% endblock %}\n', 'recurring.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المهام الدورية</h2>\n<p class="muted">كل مهمة بتتكرر وتفاصيلها.</p>\n<p class="muted small">آخر تحديث: {{ updated.get(\'recurring\', \'—\') }}</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n'}
CSS = r"""/* ============================================================
   Design tokens — DESIGN.md "lamborghini" (VoltAgent/awesome-design-md)
   True-black canvas, Lamborghini Gold #FFC000 as the only chromatic
   accent, white type, charcoal panels, hairline borders, 0 radius.
   Adapted for Arabic RTL with Tajawal: no uppercase, no tracking on
   Arabic; tracking + uppercase kept for the Latin micro labels only.
   ============================================================ */
@font-face{font-family:"Tajawal";font-weight:400;font-style:normal;font-display:swap;src:url("/f/400.ttf") format("truetype")}
@font-face{font-family:"Tajawal";font-weight:700;font-style:normal;font-display:swap;src:url("/f/700.ttf") format("truetype")}
:root{
/* colour */
--canvas:#000000;--surface-soft:#0d0d0d;--surface-card:#141414;--surface-elevated:#1f1f1f;
--hairline:#262626;--hairline-strong:#3a3a3a;
--gold:#ffc000;--gold-deep:#917300;--gold-text:#ffce3e;--gold-wash:rgba(255,192,0,.08);
--ink:#ffffff;--body:#cccccc;--muted:#999999;--muted-soft:#666666;
--ok:#5fa657;--danger:#e2564d;
/* legacy aliases kept so nothing else breaks */
--g1:#ffc000;--g2:#ffce3e;--g3:#917300;--bg:#000000;--bg2:#0d0d0d;--panel:#141414;--line:#262626;--ink2:#999999;--r:0px;
/* spacing scale */
--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:40px;--s8:64px;
/* type scale */
--t-display:44px;--t-h1:32px;--t-h2:26px;--t-h3:19px;--t-body:16px;--t-sm:14px;--t-cap:12px;--t-micro:11px;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;min-height:100%}
body{
 font-family:"Tajawal","Segoe UI",system-ui,-apple-system,"Noto Sans Arabic",Tahoma,Arial,sans-serif;
 font-size:var(--t-body);line-height:1.7;color:var(--body);
 background:var(--canvas);background-attachment:fixed;
 -webkit-font-smoothing:antialiased;
}
.card{max-width:960px;margin:0 auto;padding:var(--s5) var(--s4) var(--s8);min-height:100vh}
::selection{background:var(--gold);color:#000}

/* ---------- header ---------- */
.top{
 display:grid;grid-template-columns:1fr auto;align-items:start;gap:var(--s3) var(--s4);
 padding:var(--s5);margin:0 0 var(--s4);
 background:var(--surface-card);border:1px solid var(--hairline);border-radius:0;
 position:relative;
}
.top>div{grid-column:1;grid-row:1}
.top>.live{grid-column:2;grid-row:1;justify-self:start;align-self:start}
.top>.live2{grid-column:1/-1;grid-row:2;margin:var(--s2) 0 0;padding-top:var(--s3);border-top:1px solid var(--hairline)}
.top:after{content:"";position:absolute;inset-inline:0;bottom:-1px;height:1px;background:linear-gradient(90deg,transparent,var(--gold),transparent);opacity:.55}
.top h1{margin:0;font-size:var(--t-h1);font-weight:700;line-height:1.25;color:var(--ink);letter-spacing:0}
.gold{color:var(--gold)}
.kicker{
 margin:0 0 var(--s2);font-size:var(--t-micro);font-weight:700;letter-spacing:.18em;text-transform:uppercase;
 color:var(--gold);font-family:var(--mono);direction:ltr;text-align:right;
}
.live{
 font:700 var(--t-micro)/1 var(--mono);letter-spacing:.14em;color:var(--gold-text);
 border:1px solid var(--hairline-strong);padding:6px 10px;border-radius:0;direction:ltr;white-space:nowrap;
 display:inline-flex;align-items:center;gap:6px;
}
.live i{display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--ok);box-shadow:0 0 6px var(--ok);animation:pulse 2.4s infinite}
@keyframes pulse{50%{opacity:.3}}
@media(prefers-reduced-motion:reduce){.live i{animation:none}}

/* ---------- nav ---------- */
.nav{display:flex;flex-wrap:wrap;gap:var(--s1);padding:var(--s2) 0 var(--s3);margin:0 0 var(--s3);position:static;background:transparent}
.nav a{
 flex:0 0 auto;display:inline-flex;align-items:center;min-height:44px;padding:8px 14px;
 font-size:var(--t-sm);font-weight:500;color:var(--muted);text-decoration:none;
 background:transparent;border:1px solid var(--hairline);border-radius:0;transition:color .15s,border-color .15s,background .15s;
}
.nav a:hover{color:var(--ink);border-color:var(--hairline-strong)}
.nav a[aria-current=page]{background:var(--gold);border-color:var(--gold);color:#000;font-weight:700}

/* ---------- search ---------- */
.search{display:flex;gap:var(--s2);margin:0 0 var(--s4)}
.search input{flex:1;direction:rtl}
.search button{min-height:46px}

/* ---------- headings & copy ---------- */
.hero{
 margin:0 0 var(--s5);padding:var(--s5);
 background:var(--surface-card);border:1px solid var(--hairline);border-radius:0;
}
.hero h1,.hero h2{margin:0 0 var(--s2);font-size:var(--t-display);line-height:1.15;font-weight:700;color:var(--ink);letter-spacing:0}
.hero p{margin:0;color:var(--muted);font-size:var(--t-body)}
.hero .kicker{color:var(--gold)}
.h2{font-size:var(--t-h2);font-weight:700;color:var(--ink);margin:var(--s6) 0 var(--s2);letter-spacing:0}
.h3{font-size:var(--t-h3);font-weight:700;color:var(--gold);margin:var(--s6) 0 var(--s3);letter-spacing:0}
.muted{color:var(--muted);margin:0 0 var(--s4)}
.small{font-size:var(--t-cap);color:var(--muted-soft);margin:calc(var(--s1) * -1) 0 var(--s4)}
.inl{color:var(--gold);text-decoration:none;border-bottom:1px solid var(--gold-deep)}

/* ---------- stats ---------- */
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:var(--s2);margin:0 0 var(--s5)}
.stat{
 display:block;padding:var(--s4);text-decoration:none;color:inherit;
 background:var(--surface-card);border:1px solid var(--hairline);border-radius:0;transition:border-color .15s,background .15s;
}
.stat:hover{border-color:var(--gold);background:var(--surface-elevated)}
.stat b{display:block;font:700 34px/1.1 var(--mono);color:var(--gold);letter-spacing:-.02em}
.stat span{display:block;margin-top:var(--s1);font-size:var(--t-cap);color:var(--muted);letter-spacing:.02em}

/* ---------- rows / cards ---------- */
.rows{list-style:none;margin:0;padding:0;display:grid;gap:var(--s2)}
.rows li{background:var(--surface-card);border:1px solid var(--hairline);border-radius:0;padding:var(--s4);transition:border-color .15s,background .15s}
.rows li:hover{border-color:var(--hairline-strong)}
.rows a{display:block;color:inherit;text-decoration:none}
.rows b{display:block;font-weight:700;color:var(--ink);font-size:var(--t-body);line-height:1.55}
.rows span{display:block;margin-top:var(--s1);color:var(--muted);font-size:var(--t-sm);line-height:1.65}
.r{display:flex;justify-content:space-between;align-items:flex-start;gap:var(--s2) var(--s4);flex-wrap:wrap}
.r em{
 font-style:normal;font:var(--t-cap)/1.5 var(--mono);color:var(--gold-text);
 background:var(--gold-wash);border:1px solid var(--hairline-strong);padding:2px 8px;border-radius:0;
 direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere;white-space:nowrap;
}
.tiles{grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}
.tiles li{padding:0}
.tiles a{padding:var(--s4)}
.tiles b{color:var(--gold)}
.tag{display:inline-block!important;width:fit-content;margin-top:var(--s2)!important;font-size:var(--t-micro)!important;letter-spacing:.06em;padding:2px 8px;border-radius:0;border:1px solid var(--hairline-strong);color:var(--muted)!important}
.tag.ok{border-color:var(--ok);color:#8fd6a6!important}
.reply{color:var(--body)!important;border-inline-start:2px solid var(--gold);padding-inline-start:var(--s3);margin-top:var(--s2)!important}
.live2{display:block;font-size:var(--t-cap);color:var(--gold-text);opacity:.9;margin-top:var(--s2)}
.proj{position:relative;padding-inline-end:var(--s5)}
.chev{position:absolute;inset-inline-end:0;top:50%;transform:translateY(-50%);font-style:normal;font-size:22px;color:var(--gold-deep)}
.back{margin:var(--s4) 0 0}
.back a{color:var(--gold);text-decoration:none;display:inline-flex;min-height:44px;align-items:center}
.pj h2{font-size:var(--t-h2)}
.pj .r{align-items:center}
.links a{display:block}
.links .u{direction:ltr;text-align:left;font-size:var(--t-cap);color:var(--gold-text);overflow-wrap:anywhere;margin-top:var(--s1);font-family:var(--mono)}

/* ---------- forms ---------- */
.form{display:grid;gap:var(--s4);max-width:420px;margin:0 auto;padding:var(--s5);background:var(--surface-card);border:1px solid var(--hairline);border-radius:0}
.form.wide{max-width:none;margin:0 0 var(--s3)}
label{display:grid;gap:var(--s2);font-size:var(--t-cap);letter-spacing:.04em;color:var(--muted)}
input,textarea,button{font-family:inherit}
input,textarea{
 font:inherit;font-size:var(--t-body);padding:var(--s3) var(--s4);border:1px solid var(--hairline-strong);border-radius:0;
 background:var(--surface-soft);color:var(--ink);
}
input{direction:ltr}
.search input{direction:rtl}
textarea{resize:vertical;min-height:88px;line-height:1.6}
input:focus,textarea:focus{outline:2px solid var(--gold);outline-offset:1px;border-color:var(--gold)}
button{
 font:inherit;font-weight:700;font-size:var(--t-body);padding:var(--s3) var(--s5);min-height:46px;
 border:1px solid var(--gold);border-radius:0;background:var(--gold);color:#000;cursor:pointer;
 transition:background .15s,border-color .15s,color .15s;
}
button:hover{background:var(--gold-text);border-color:var(--gold-text)}
button:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
button.ghost{background:transparent;color:var(--ink);border:1px solid rgba(255,255,255,.5)}
button.ghost:hover{background:transparent;border-color:var(--gold);color:var(--gold)}
.err{color:var(--danger);font-size:var(--t-sm);margin:var(--s2) 0}
.logout{margin-top:var(--s7)}
.pre{direction:ltr;overflow-wrap:anywhere;white-space:pre-wrap;background:var(--surface-soft);border:1px solid var(--hairline);padding:var(--s3);border-radius:0;font-family:var(--mono);font-size:var(--t-cap)}

/* ---------- tables ---------- */
table{width:100%;border-collapse:collapse;margin:0 0 var(--s5);font-size:var(--t-sm)}
caption{caption-side:top;text-align:right;color:var(--muted);font-size:var(--t-cap);padding-bottom:var(--s2)}
th,td{padding:var(--s3) var(--s3);text-align:right;border-bottom:1px solid var(--hairline);vertical-align:top}
th{font-size:var(--t-micro);letter-spacing:.1em;color:var(--gold);font-weight:700;border-bottom-color:var(--hairline-strong)}
tbody tr:hover{background:var(--surface-card)}

/* ---------- todo board ---------- */
[hidden]{display:none!important}
.tgroup{margin:0 0 var(--s6)}
.th{font-size:var(--t-h3);margin:var(--s6) 0 var(--s3);font-weight:700;color:var(--gold)}
.th.urgent{color:#ff9a8a}
.tcount{font:700 var(--t-micro) var(--mono);border:1px solid var(--hairline-strong);border-radius:0;padding:1px 8px;margin-inline-start:var(--s2);color:var(--muted)}
.tlist{display:flex;flex-direction:column;gap:var(--s2)}
.tcard{background:var(--surface-card);border:1px solid var(--hairline);border-radius:0;padding:var(--s4)}
.tcard.u{border-inline-start:2px solid var(--danger)}
.tcard.isdone{opacity:.5}
.tt{display:flex;flex-direction:column;gap:var(--s2);margin-bottom:var(--s2)}
.tt b{font-size:var(--t-h3);line-height:1.5;color:var(--ink)}
.tdl{align-self:flex-start;font-size:var(--t-cap);color:var(--gold-text);border:1px solid var(--hairline-strong);border-radius:0;padding:1px 8px}
.tdl.hot{color:#ff9a8a;border-color:#6b2f27}
.tcard p{margin:var(--s1) 0;font-size:var(--t-sm);color:var(--body)}
.tcard p i{font-style:normal;font-size:var(--t-micro);letter-spacing:.08em;color:var(--gold);display:block;opacity:.9}
.tl{display:inline-block;margin-top:var(--s2);color:var(--gold);text-decoration:underline;font-size:var(--t-sm)}
.tbtn{display:block;width:100%;margin-top:var(--s3);min-height:46px;border-radius:0;border:1px solid var(--hairline-strong);background:var(--surface-elevated);color:var(--ink);font:700 var(--t-body) inherit;font-family:inherit;cursor:pointer}
.tbtn:hover{background:var(--gold);border-color:var(--gold);color:#000}
.tcode{display:block;direction:ltr;text-align:left;font-family:var(--mono);font-size:var(--t-micro);white-space:nowrap;overflow-x:auto;user-select:all;background:var(--surface-soft);border:1px solid var(--hairline);border-radius:0;padding:var(--s2) var(--s3);margin:var(--s2) 0}
.tdet{margin-top:var(--s6)}
.tdet summary{cursor:pointer;color:var(--muted);padding:var(--s2) 0;font-size:var(--t-sm)}
.tempty{padding:var(--s4);border:1px dashed var(--hairline-strong);border-radius:0;text-align:center;color:var(--gold)}


/* long unbroken strings (URLs, ids) must never widen the page */
body{overflow-wrap:anywhere}
.rows li,.rows b,.rows span,.tcard,.hero,.top{min-width:0}
.rows b,.rows span,.tcard p,.hero p,.reply{overflow-wrap:anywhere;word-break:break-word}
.r>*{min-width:0}

/* ---------- mobile ---------- */
@media(max-width:560px){
 :root{--t-display:32px;--t-h1:26px;--t-h2:22px;--t-h3:18px}
 .card{padding:var(--s3) var(--s3) var(--s7)}
 .top{padding:var(--s4)}
 .hero{padding:var(--s4)}
 .nav a{padding:8px 12px;font-size:var(--t-cap)}
 .stat b{font-size:28px}
}"""
_L='_layout.html'
_old="[('home','الرئيسية','home'),"
_new="[('todo','المطلوب منك','todo_page'),('home','نظرة عامة','overview'),"
assert _old in TEMPLATES[_L]
TEMPLATES[_L]=TEMPLATES[_L].replace(_old,_new)
TEMPLATES['todo.html'] = '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المطلوب منك</h2>\n<p class="muted">كل حاجة واقفة عليك في مكان واحد. اضغط "تم" لما تخلّص حاجة وهتختفي من هنا.</p>\n<p class="muted small">فاضل <b id="tleft">{{ total }}</b> من {{ total }}</p>\n<p id="tempty" class="tempty" hidden>خلّصت كل حاجة.</p>\n{% for gname, items in groups %}\n<section class="tgroup" data-gs="{{ loop.index }}"{% if not items %} hidden{% endif %}>\n<h3 class="th{% if loop.index == 1 %} urgent{% endif %}">{{ gname }} <span class="tcount">{{ items|length }}</span></h3>\n<div class="tlist" id="tl-{{ loop.index }}">\n{% for i in items %}\n<article class="tcard{% if gname == \'عاجل\' %} u{% endif %}" data-id="{{ i.get(\'id\') }}" data-g="{{ 1 if gname == \'عاجل\' else (2 if gname == \'هذا الأسبوع\' else 3) }}">\n<div class="tt"><b>{{ i.get(\'title\') }}</b>\n{% if i.get(\'deadline_text\') %}<span class="tdl{% if i.left is not none and i.left <= 3 %} hot{% endif %}">{{ i.get(\'deadline_text\') }}{% if i.left is not none and i.left >= 0 %} · باقي {{ i.left }} يوم{% elif i.left is not none %} · فات الميعاد{% endif %}</span>{% endif %}</div>\n<p class="tw"><i>ليه مهم</i> {{ i.get(\'why\') }}</p>\n<p class="ta"><i>اعمل إيه</i> {{ i.get(\'action\') }}</p>\n{% if i.get(\'code\') %}<code class="tcode">{{ i.get(\'code\') }}</code>{% endif %}\n{% if i.get(\'link\') %}<a class="tl" href="{{ i.get(\'link\') }}" rel="noopener noreferrer" target="_blank">افتح الرابط</a>{% endif %}\n<button type="button" class="tbtn">تم</button>\n</article>\n{% endfor %}\n</div>\n</section>\n{% endfor %}\n<details id="tdetails" class="tdet" hidden><summary>اللي خلص (<span id="tdn">0</span>)</summary><div id="tdone" class="tlist"></div></details>\n<script src="/todo.js" defer></script>\n{% endblock %}\n'
app.jinja_loader = DictLoader(TEMPLATES)


@app.get("/s.css")
def css():
    return CSS, 200, {"Content-Type": "text/css; charset=utf-8"}
