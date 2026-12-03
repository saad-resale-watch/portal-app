import hmac
import json
import os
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
    try:
        data = json.loads(os.environ.get("SITE_DATA", "{}"))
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
        "default-src 'none'; style-src 'self'; script-src 'none'; img-src 'self' data:; form-action 'self'; "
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


@app.get("/")
@login_required
def home():
    d = load_data()
    done = sorted(d.get("done", []), key=lambda x: str(x.get("ts", "")), reverse=True)
    stats = [
        (len(d.get("projects", [])), "مشاريع", "projects"),
        (len(done), "اتنفّذ", "log"),
        (len(d.get("recurring", [])), "مهام دورية", "recurring"),
        (len(d.get("accounts", [])), "حسابات", "accounts"),
        (len(d.get("needs", [])), "محتاجين منك", "needs"),
        (sum(1 for r in REQUESTS if not reply_for(r, d)), "طلبات مستنية", "requests_page"),
    ]
    return render_template("home.html", page="home", stats=stats, recent=done[:5])


# ---- change requests (stored in memory; optionally mirrored to a private GitHub issue) ----
REQUESTS = deque(maxlen=200)
REQ_TIMES = deque()
try:
    from zoneinfo import ZoneInfo
    CAIRO = ZoneInfo("Africa/Cairo")
except Exception:  # pragma: no cover
    from datetime import timezone
    CAIRO = timezone(timedelta(hours=2))


def reply_for(r, d=None):
    d = d if d is not None else load_data()
    rep = d.get("replies", {})
    v = rep.get(r["id"]) if isinstance(rep, dict) else None
    return v if isinstance(v, str) else ""


def mirror_issue(r):
    tok = os.environ.get("GH_TOKEN", "")
    repo = os.environ.get("GH_REPO", "")
    if not tok or not repo or "/" not in repo:
        return
    import urllib.request
    body = json.dumps({"title": "طلب " + r["id"], "body": "المشروع: %s\n\n%s" % (r.get("project") or "-", r["text"])}).encode()
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/issues" % repo, data=body, method="POST",
        headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json", "Content-Type": "application/json", "User-Agent": "saad-hub"})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:
        pass


def req_view(project=None):
    d = load_data()
    out = []
    for r in reversed(REQUESTS):
        if project is not None and r.get("project") != project:
            continue
        out.append(dict(r, reply=reply_for(r, d)))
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
            mirror_issue(r)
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
    return render_template("projects.html", page="projects", items=section("projects"))


@app.get("/projects/<int:idx>")
@login_required
def project(idx):
    items = section("projects")
    if idx < 0 or idx >= len(items) or not isinstance(items[idx], dict):
        abort(404)
    return render_template("project.html", page="projects", p=items[idx], reqs=req_view(items[idx].get("name")))


@app.get("/needs")
@login_required
def needs():
    return render_template("needs.html", page="needs", items=section("needs"))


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


TEMPLATES = {'search.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">نتائج البحث</h2>\n<p class="muted">{{ hits|length }} نتيجة لـ "{{ q }}"</p>\n<ul class="rows">{% for sec, title, text, url in hits %}\n<li><a href="{{ url }}"><div class="r"><b>{{ title }}</b><em>{{ sec }}</em></div>{% if text %}<span>{{ text }}</span>{% endif %}</a></li>{% endfor %}</ul>\n{% endblock %}\n', 'accounts.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">الحسابات</h2>\n<p class="muted">أسماء الحسابات واليوزر فقط. الباسوردات في الخزنة ومش هنا.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'log.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">سجل المنفّذ</h2>\n<p class="muted">الأحدث فوق. التوقيت بتوقيت القاهرة.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'home.html': '{% extends "_layout.html" %}\n{% block content %}\n<div class="hero"><p class="kicker">// DASHBOARD</p><h2>أهلًا يا سعد</h2><p>كل اللي بيشتغل باسمك في مكان واحد. اطلب أي تعديل من صفحة <a class="inl" href="{{ url_for(\'requests_page\') }}">طلبات التعديل</a> أو من جوه أي مشروع.</p></div>\n<div class="stats">\n{% for n, label, ep in stats %}<a class="stat" href="{{ url_for(ep) }}"><b>{{ n }}</b><span>{{ label }}</span></a>{% endfor %}\n</div>\n<h3 class="h3">آخر اللي اتنفّذ</h3>\n<ul class="rows">\n{% for i in recent %}<li><div class="r"><b>{{ i.get(\'text\') }}</b><em>{{ i.get(\'ts\') }}</em></div></li>{% endfor %}\n</ul>\n<p class="back"><a href="{{ url_for(\'log\') }}">كل السجل ‹</a></p>\n<h3 class="h3">اختصارات</h3>\n<ul class="rows tiles">\n<li><a href="{{ url_for(\'projects\') }}"><b>المشاريع</b><span>تفاصيل كل مشروع وطلب تعديل عليه.</span></a></li>\n<li><a href="{{ url_for(\'requests_page\') }}"><b>طلبات التعديل</b><span>اكتب "عايز ده يتغير" وهيتنفّذ.</span></a></li>\n<li><a href="{{ url_for(\'needs\') }}"><b>محتاجين منك</b><span>خطوات لازم تعملها بنفسك.</span></a></li>\n<li><a href="{{ url_for(\'recurring\') }}"><b>المهام الدورية</b><span>اللي بيتكرر وميعاده.</span></a></li>\n</ul>\n{% endblock %}\n', 'setup.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><h1>إعداد أولي</h1></div>\n{% if hash %}\n<p>الـ hash:</p>\n<pre id="hash" class="pre">{{ hash }}</pre>\n{% else %}\n<form method="post" action="{{ url_for(\'setup\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>token<input name="token" type="password" maxlength="128" required></label>\n<label>password<input name="password" type="password" maxlength="256" required></label>\n{% if msg %}<p class="err">{{ msg }}</p>{% endif %}\n<button type="submit">إنشاء hash</button>\n</form>\n{% endif %}\n{% endblock %}\n', '_reqform.html': '<form method="post" action="{{ url_for(\'requests_page\') }}" class="form wide">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<input type="hidden" name="project" value="{{ proj or \'\' }}">\n<label>{% if proj %}تعليق أو تعديل على: {{ proj }}{% else %}إيه المطلوب؟{% endif %}<textarea name="text" maxlength="500" rows="3" required placeholder="مثلًا: غيّر اسم المشروع / ضيف قسم / شيل ده"></textarea></label>\n<button type="submit">ابعت الطلب</button>\n</form>\n', 'projects.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المشاريع</h2>\n<p class="muted">المشاريع الجارية وحالة كل واحد. دوس على أي مشروع تشوف تفاصيله وروابطه.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><a class="proj" href="{{ url_for(\'project\', idx=loop.index0) }}"><div class="r"><b>{{ i.get(\'name\') }}</b>{% if i.get(\'value\') %}<em>{{ i.get(\'value\') }}</em>{% endif %}</div>{% if i.get(\'detail\') %}<span>{{ i.get(\'detail\') }}</span>{% endif %}<i class="chev" aria-hidden="true">‹</i></a></li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'login.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><p class="kicker">دخول</p><h1>سعد حسن</h1><p>الصفحة دي خاصة.</p></div>\n<form method="post" action="{{ url_for(\'login\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>اليوزر<input name="username" type="text" maxlength="64" required autocomplete="username" autocapitalize="none"></label>\n<label>الباسورد<input name="password" type="password" maxlength="256" required autocomplete="current-password"></label>\n{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}\n<button type="submit">دخول</button>\n</form>\n{% endblock %}\n', 'project.html': '{% extends "_layout.html" %}\n{% block content %}\n<p class="back"><a href="{{ url_for(\'projects\') }}">› كل المشاريع</a></p>\n<div class="hero pj"><div class="r"><h2>{{ p.get(\'name\') }}</h2>{% if p.get(\'value\') %}<em>{{ p.get(\'value\') }}</em>{% endif %}</div>{% if p.get(\'detail\') %}<p>{{ p.get(\'detail\') }}</p>{% endif %}</div>\n{% if p.get(\'points\') %}\n<h3 class="h3">التفاصيل</h3>\n<ul class="rows">{% for t in p.get(\'points\') %}<li>{{ t }}</li>{% endfor %}</ul>\n{% endif %}\n{% if p.get(\'links\') %}\n<h3 class="h3">الروابط</h3>\n<ul class="rows links">\n{% for l in p.get(\'links\') %}{% if l.get(\'url\',\'\').startswith(\'https://\') %}\n<li><a href="{{ l.get(\'url\') }}" target="_blank" rel="noopener noreferrer"><b>{{ l.get(\'label\') }}</b>{% if l.get(\'note\') %}<span>{{ l.get(\'note\') }}</span>{% endif %}<span class="u">{{ l.get(\'url\')|replace(\'https://\',\'\') }}</span></a></li>\n{% endif %}{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش روابط مباشرة للمشروع ده، التفاصيل فوق.</p>{% endif %}\n<h3 class="h3">تعليق أو تعديل على المشروع</h3>\n{% set proj = p.get(\'name\') %}{% include "_reqform.html" %}\n{% if reqs %}<ul class="rows">{% for r in reqs %}<li><div class="r"><b>{{ r.get(\'text\') }}</b><em>{{ r.get(\'ts\') }}</em></div><span class="tag {{ \'ok\' if r.get(\'reply\') else \'\' }}">{{ \'اتنفّذ\' if r.get(\'reply\') else \'مستني\' }}</span>{% if r.get(\'reply\') %}<span class="reply">{{ r.get(\'reply\') }}</span>{% endif %}</li>{% endfor %}</ul>{% endif %}\n{% endblock %}\n', 'requests.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">طلبات التعديل</h2>\n<p class="muted">اكتب تعليق أو "عايز ده يتغير". بيتسجّل هنا وبيوصلني، وبنفّذه وبرد عليك تحت الطلب. التنفيذ مش لحظي، بيتم في دقائق لساعات.</p>\n{% include "_reqform.html" %}\n<h3 class="h3">طلباتك</h3>\n{% if items %}\n<ul class="rows">{% for r in items %}\n<li><div class="r"><b>{{ r.get(\'text\') }}</b><em>{{ r.get(\'ts\') }}</em></div>\n<span class="tag {{ \'ok\' if r.get(\'reply\') else \'\' }}">{{ \'اتنفّذ\' if r.get(\'reply\') else \'مستني\' }}{% if r.get(\'project\') %} · {{ r.get(\'project\') }}{% endif %}</span>\n{% if r.get(\'reply\') %}<span class="reply">{{ r.get(\'reply\') }}</span>{% endif %}</li>{% endfor %}</ul>\n{% else %}<p class="muted">مفيش طلبات لسه.</p>{% endif %}\n{% endblock %}\n', 'needs.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">محتاجين منك</h2>\n<p class="muted">خطوات مش هقدر أعملها بدالك لأنها محتاجة وشك أو موبايلك.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'base.html': '<!doctype html>\n<html lang="ar" dir="rtl">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<meta name="robots" content="noindex, nofollow, noarchive">\n<title>سعد حسن</title>\n<link rel="stylesheet" href="{{ url_for(\'css\') }}">\n</head>\n<body>\n<main class="card">\n{% block body %}{% endblock %}\n</main>\n</body>\n</html>\n', '_layout.html': '{% extends "base.html" %}\n{% block body %}\n<header class="top"><div><p class="kicker">// PERSONAL CONTROL PANEL</p><h1>سعد <span class="gold">حسن</span></h1></div><span class="live"><i></i> ONLINE</span></header>\n<nav class="nav">\n{% for key, label, endpoint in [(\'home\',\'الرئيسية\',\'home\'),(\'projects\',\'المشاريع\',\'projects\'),(\'log\',\'سجل المنفّذ\',\'log\'),(\'recurring\',\'المهام الدورية\',\'recurring\'),(\'accounts\',\'الحسابات\',\'accounts\'),(\'needs\',\'محتاجين منك\',\'needs\'),(\'requests\',\'طلبات التعديل\',\'requests_page\')] %}\n<a href="{{ url_for(endpoint) }}"{% if page == key %} aria-current="page"{% endif %}>{{ label }}</a>\n{% endfor %}\n</nav>\n<form method="get" action="{{ url_for(\'search\') }}" class="search"><input name="q" type="search" maxlength="60" placeholder="ابحث في كل حاجة..." value="{{ q or \'\' }}" aria-label="بحث"><button type="submit">بحث</button></form>\n{% block content %}{% endblock %}\n<form method="post" action="{{ url_for(\'logout\') }}" class="logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button type="submit" class="ghost">خروج</button></form>\n{% endblock %}\n', 'recurring.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المهام الدورية</h2>\n<p class="muted">كل مهمة بتتكرر وتفاصيلها.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n'}
CSS = ':root{--g1:#d4af37;--g2:#f6d56a;--g3:#8a6d12;--bg:#07070a;--bg2:#101015;--panel:#14141a;--line:#2a2618;--ink:#f5f3ec;--ink2:#a9a597;--r:16px}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}\nhtml,body{margin:0;min-height:100%}\nbody{font-family:"Segoe UI",system-ui,-apple-system,"Noto Sans Arabic","Noto Kufi Arabic",Tahoma,Arial,sans-serif;color:var(--ink);background:radial-gradient(900px 420px at 90% -10%,rgba(212,175,55,.18),transparent 60%),linear-gradient(rgba(212,175,55,.045) 1px,transparent 1px) 0 0/36px 36px,linear-gradient(90deg,rgba(212,175,55,.045) 1px,transparent 1px) 0 0/36px 36px,var(--bg);background-attachment:fixed;line-height:1.75;font-size:16px}\n.card{max-width:900px;margin:0 auto;padding:20px 16px 56px;min-height:100vh}\n.gold{color:var(--g2)}\n.top{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:22px;margin:0 0 14px;border-radius:22px;background:linear-gradient(135deg,#0d0d11,#17140a);border:1px solid var(--g3);box-shadow:0 0 0 1px rgba(246,213,106,.06),0 18px 50px -20px rgba(212,175,55,.45)}\n.top h1{font-weight:700;font-size:28px;margin:0;line-height:1.3}\n.kicker{margin:0 0 4px;font-size:12px;letter-spacing:.14em;color:var(--g1);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;direction:ltr;text-align:right}\n.live{font:600 11px ui-monospace,Menlo,monospace;letter-spacing:.12em;color:var(--g2);border:1px solid var(--g3);padding:4px 10px;border-radius:999px;direction:ltr;white-space:nowrap}\n.live i{display:inline-block;width:7px;height:7px;border-radius:50%;background:#3ddc84;margin-inline-end:6px;box-shadow:0 0 8px #3ddc84;animation:p 2s infinite}\n@keyframes p{50%{opacity:.35}}\n.nav{display:flex;gap:8px;overflow-x:auto;padding:4px 2px 10px;margin:0 0 6px;position:sticky;top:0;z-index:5;background:linear-gradient(180deg,var(--bg) 70%,rgba(7,7,10,0));scrollbar-width:none}\n.nav::-webkit-scrollbar{display:none}\n.nav a{flex:0 0 auto;padding:9px 16px;min-height:44px;display:inline-flex;align-items:center;border-radius:999px;background:var(--panel);border:1px solid var(--line);color:var(--ink2);text-decoration:none;font-size:15px;transition:.2s}\n.nav a:hover{border-color:var(--g1);color:var(--g2)}\n.nav a[aria-current=page]{background:linear-gradient(135deg,var(--g1),var(--g2));border-color:transparent;color:#120e00;font-weight:700;box-shadow:0 8px 22px -8px rgba(212,175,55,.7)}\n.search{display:flex;gap:8px;margin:6px 0 10px}\n.search input{flex:1;direction:rtl}\n.search button{min-height:46px}\n.hero{margin:12px 0 18px;padding:24px 22px;border-radius:var(--r);background:linear-gradient(160deg,var(--panel),#0f0f13);border:1px solid var(--line);position:relative;overflow:hidden}\n.hero:before{content:"";position:absolute;inset-inline-start:0;top:0;bottom:0;width:3px;background:linear-gradient(var(--g2),var(--g3))}\n.hero .kicker{color:var(--g1)}\n.hero h2{margin:0 0 6px;font-weight:700;font-size:26px}\n.hero p{margin:0;color:var(--ink2)}\n.inl{color:var(--g2)}\n.h2{font-weight:700;font-size:24px;margin:18px 0 2px}\n.h3{font-weight:700;font-size:18px;margin:22px 0 8px;color:var(--g2)}\n.muted{color:var(--ink2);margin:0 0 14px}\n.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:0 0 6px}\n.stat{display:block;padding:14px 16px;border-radius:14px;background:var(--panel);border:1px solid var(--line);text-decoration:none;color:inherit;transition:.2s}\n.stat:hover{border-color:var(--g1);transform:translateY(-2px);box-shadow:0 10px 26px -14px rgba(212,175,55,.6)}\n.stat b{display:block;font:700 30px/1.2 ui-monospace,Menlo,monospace;color:var(--g2)}\n.stat span{color:var(--ink2);font-size:14px}\n.rows{list-style:none;margin:0;padding:0;display:grid;gap:10px}\n.rows li{padding:14px 16px;background:var(--panel);border:1px solid var(--line);border-radius:14px;transition:.2s}\n.rows li:hover{border-color:var(--g3)}\n.rows a{display:block;color:inherit;text-decoration:none}\n.tiles{grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}\n.tiles li{padding:0}.tiles a{padding:16px}\n.rows b{display:block;font-weight:600}\n.rows span{display:block;color:var(--ink2);font-size:14.5px;margin-top:2px}\n.r{display:flex;justify-content:space-between;align-items:flex-start;gap:10px 14px;flex-wrap:wrap}\n.r em{font-style:normal;font:12px ui-monospace,Menlo,monospace;color:var(--g2);background:rgba(212,175,55,.1);border:1px solid var(--g3);padding:2px 10px;border-radius:999px;direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere}\n.tag{display:inline-block!important;width:fit-content;margin-top:6px!important;font-size:12px!important;padding:1px 10px;border-radius:999px;border:1px solid var(--g3);color:var(--g2)!important}\n.tag.ok{border-color:#2f7d4f;color:#6be39b!important}\n.reply{color:var(--ink)!important;border-inline-start:2px solid var(--g1);padding-inline-start:10px;margin-top:8px!important}\n.form{display:grid;gap:14px;max-width:380px;margin:0 auto;padding:22px;background:var(--panel);border:1px solid var(--g3);border-radius:var(--r);box-shadow:0 20px 50px -26px rgba(212,175,55,.5)}\n.form.wide{max-width:none;margin:0 0 6px}\nlabel{display:grid;gap:6px;font-size:14px;color:var(--ink2)}\ninput,textarea{font:inherit;padding:13px 14px;border:1px solid #3a3320;border-radius:12px;background:#0b0b0e;color:var(--ink)}\ninput{direction:ltr}\n.search input{direction:rtl}\ntextarea{resize:vertical;min-height:84px}\ninput:focus,textarea:focus{outline:3px solid rgba(212,175,55,.28);border-color:var(--g1)}\nbutton{font:inherit;font-weight:700;padding:12px 20px;border:0;border-radius:12px;color:#120e00;background:linear-gradient(135deg,var(--g2),var(--g1));cursor:pointer;min-height:46px;box-shadow:0 10px 24px -12px rgba(212,175,55,.9);transition:.15s}\nbutton:hover{filter:brightness(1.08)}\nbutton.ghost{background:transparent;color:var(--g2);border:1px solid var(--g3);box-shadow:none}\n.err{color:#ff6b78;margin:0}\n.logout{margin-top:32px}\n.pre{direction:ltr;overflow-wrap:anywhere;white-space:pre-wrap;background:#0b0b0e;padding:12px;border-radius:12px}\n.proj{position:relative;padding-inline-end:22px}\n.chev{position:absolute;inset-inline-end:2px;top:50%;transform:translateY(-50%);font-style:normal;font-size:26px;color:var(--g1)}\n.back{margin:14px 0 0}.back a{color:var(--g2);text-decoration:none;display:inline-flex;min-height:44px;align-items:center}\n.pj h2{font-size:23px}.pj .r{align-items:center}\n.links a{display:block}.links .u{direction:ltr;text-align:left;font-size:12.5px;color:var(--g2);overflow-wrap:anywhere;margin-top:4px}\n@media(max-width:520px){.card{padding:12px 12px 48px}.top{border-radius:18px;padding:16px}.top h1{font-size:23px}.hero{padding:18px}.hero h2{font-size:22px}.h2{font-size:21px}}\n'
app.jinja_loader = DictLoader(TEMPLATES)


@app.get("/s.css")
def css():
    return CSS, 200, {"Content-Type": "text/css; charset=utf-8"}
