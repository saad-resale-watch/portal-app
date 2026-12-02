import hmac
import json
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta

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
        "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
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
    return render_template("home.html", page="home")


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
    return render_template("project.html", page="projects", p=items[idx])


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


TEMPLATES = {'accounts.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">الحسابات</h2>\n<p class="muted">أسماء الحسابات واليوزر فقط. الباسوردات في الخزنة ومش هنا.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'log.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">سجل المنفّذ</h2>\n<p class="muted">الأحدث فوق. التوقيت بتوقيت القاهرة.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'home.html': '{% extends "_layout.html" %}\n{% block content %}\n<div class="hero"><p class="kicker">الصفحة الرئيسية</p><h2>أهلًا يا سعد</h2><p>هنا كل اللي بيشتغل باسمك: الحسابات، المهام الدورية، وسجل اللي اتعمل بالتاريخ والوقت.</p></div>\n<ul class="rows">\n<li><a href="{{ url_for(\'accounts\') }}"><b>الحسابات</b><span>أسماء الحسابات واليوزر فقط، بدون أي باسورد.</span></a></li>\n<li><a href="{{ url_for(\'recurring\') }}"><b>المهام الدورية</b><span>كل مهمة بتتكرر وتفاصيلها وميعادها.</span></a></li>\n<li><a href="{{ url_for(\'log\') }}"><b>سجل المنفّذ</b><span>اللي اتعمل بالتاريخ والوقت.</span></a></li>\n<li><a href="{{ url_for(\'projects\') }}"><b>المشاريع</b><span>المشاريع الجارية وحالة كل واحد.</span></a></li>\n<li><a href="{{ url_for(\'needs\') }}"><b>محتاجين منك</b><span>خطوات لازم تعملها بنفسك.</span></a></li>\n</ul>\n{% endblock %}\n', 'setup.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><h1>إعداد أولي</h1></div>\n{% if hash %}\n<p>الـ hash:</p>\n<pre id="hash" class="pre">{{ hash }}</pre>\n{% else %}\n<form method="post" action="{{ url_for(\'setup\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>token<input name="token" type="password" maxlength="128" required></label>\n<label>password<input name="password" type="password" maxlength="256" required></label>\n{% if msg %}<p class="err">{{ msg }}</p>{% endif %}\n<button type="submit">إنشاء hash</button>\n</form>\n{% endif %}\n{% endblock %}\n', 'projects.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المشاريع</h2>\n<p class="muted">المشاريع الجارية وحالة كل واحد. دوس على أي مشروع تشوف تفاصيله وروابطه.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><a class="proj" href="{{ url_for(\'project\', idx=loop.index0) }}"><div class="r"><b>{{ i.get(\'name\') }}</b>{% if i.get(\'value\') %}<em>{{ i.get(\'value\') }}</em>{% endif %}</div>{% if i.get(\'detail\') %}<span>{{ i.get(\'detail\') }}</span>{% endif %}<i class="chev" aria-hidden="true">‹</i></a></li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'login.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><p class="kicker">دخول</p><h1>سعد حسن</h1><p>الصفحة دي خاصة.</p></div>\n<form method="post" action="{{ url_for(\'login\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>اليوزر<input name="username" type="text" maxlength="64" required autocomplete="username" autocapitalize="none"></label>\n<label>الباسورد<input name="password" type="password" maxlength="256" required autocomplete="current-password"></label>\n{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}\n<button type="submit">دخول</button>\n</form>\n{% endblock %}\n', 'needs.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">محتاجين منك</h2>\n<p class="muted">خطوات مش هقدر أعملها بدالك لأنها محتاجة وشك أو موبايلك.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'base.html': '<!doctype html>\n<html lang="ar" dir="rtl">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<meta name="robots" content="noindex, nofollow, noarchive">\n<title>سعد حسن</title>\n<link rel="stylesheet" href="{{ url_for(\'css\') }}">\n</head>\n<body>\n<main class="card">\n{% block body %}{% endblock %}\n</main>\n</body>\n</html>\n', '_layout.html': '{% extends "base.html" %}\n{% block body %}\n<header class="top"><p class="kicker">لوحة التحكم الشخصية</p><h1>سعد حسن</h1></header>\n<nav class="nav">\n{% for key, label, endpoint in [(\'home\',\'الرئيسية\',\'home\'),(\'accounts\',\'الحسابات\',\'accounts\'),(\'recurring\',\'المهام الدورية\',\'recurring\'),(\'log\',\'سجل المنفّذ\',\'log\'),(\'projects\',\'المشاريع\',\'projects\'),(\'needs\',\'محتاجين منك\',\'needs\')] %}\n<a href="{{ url_for(endpoint) }}"{% if page == key %} aria-current="page"{% endif %}>{{ label }}</a>\n{% endfor %}\n</nav>\n{% block content %}{% endblock %}\n<form method="post" action="{{ url_for(\'logout\') }}" class="logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button type="submit" class="ghost">خروج</button></form>\n{% endblock %}\n', 'recurring.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المهام الدورية</h2>\n<p class="muted">كل مهمة بتتكرر وتفاصيلها.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'project.html': '{% extends "_layout.html" %}\n{% block content %}\n<p class="back"><a href="{{ url_for(\'projects\') }}">› كل المشاريع</a></p>\n<div class="hero pj"><div class="r"><h2>{{ p.get(\'name\') }}</h2>{% if p.get(\'value\') %}<em>{{ p.get(\'value\') }}</em>{% endif %}</div>{% if p.get(\'detail\') %}<p>{{ p.get(\'detail\') }}</p>{% endif %}</div>\n{% if p.get(\'points\') %}\n<h3 class="h3">التفاصيل</h3>\n<ul class="rows">{% for t in p.get(\'points\') %}<li>{{ t }}</li>{% endfor %}</ul>\n{% endif %}\n{% if p.get(\'links\') %}\n<h3 class="h3">الروابط</h3>\n<ul class="rows links">\n{% for l in p.get(\'links\') %}{% if l.get(\'url\',\'\').startswith(\'https://\') %}\n<li><a href="{{ l.get(\'url\') }}" target="_blank" rel="noopener noreferrer"><b>{{ l.get(\'label\') }}</b>{% if l.get(\'note\') %}<span>{{ l.get(\'note\') }}</span>{% endif %}<span class="u">{{ l.get(\'url\')|replace(\'https://\',\'\') }}</span></a></li>\n{% endif %}{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش روابط مباشرة للمشروع ده، التفاصيل فوق.</p>{% endif %}\n{% endblock %}\n'}
CSS = ':root{--v1:#8b3dff;--v2:#b980ff;--v3:#f3eaff;--ink:#190a3a;--ink2:#625680;--line:#e6d9ff;--card:#fff;--r:18px}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}\nhtml,body{margin:0;min-height:100%}\nbody{font-family:"Segoe UI",system-ui,-apple-system,"Noto Sans Arabic","Noto Kufi Arabic",Tahoma,Arial,sans-serif;color:var(--ink);background:radial-gradient(1200px 500px at 85% -10%,#e2ccff 0%,transparent 60%),linear-gradient(180deg,#faf6ff 0%,#fff 45%,#f6efff 100%);background-attachment:fixed;line-height:1.75;font-size:16px}\n.card{max-width:880px;margin:0 auto;padding:20px 16px 56px;min-height:100vh}\n.top{padding:22px 22px 18px;margin:0 0 14px;border-radius:24px;color:#fff;background:linear-gradient(135deg,#6a1be0 0%,#8b3dff 55%,#c28bff 100%);box-shadow:0 14px 40px -14px rgba(106,27,224,.55)}\n.top h1{font-weight:700;font-size:28px;margin:0;line-height:1.3}\n.kicker{margin:0 0 4px;font-size:13px;letter-spacing:.02em;opacity:.85}\n.top .kicker{color:#f1e4ff}\n.nav{display:flex;gap:8px;overflow-x:auto;padding:4px 2px 10px;margin:0 0 6px;position:sticky;top:0;z-index:5;background:linear-gradient(180deg,#faf6ff 70%,rgba(250,246,255,0));scrollbar-width:none}\n.nav::-webkit-scrollbar{display:none}\n.nav a{flex:0 0 auto;padding:9px 16px;min-height:44px;display:inline-flex;align-items:center;border-radius:999px;background:#fff;border:1px solid var(--line);color:var(--ink2);text-decoration:none;font-size:15px;transition:.15s}\n.nav a:hover{border-color:var(--v2);color:var(--v1)}\n.nav a[aria-current=page]{background:linear-gradient(135deg,#8b3dff,#b980ff);border-color:transparent;color:#fff;font-weight:600;box-shadow:0 8px 18px -8px rgba(139,61,255,.7)}\n.hero{margin:12px 0 18px;padding:24px 22px;border-radius:var(--r);background:#fff;border:1px solid var(--line);box-shadow:0 10px 30px -18px rgba(106,27,224,.4)}\n.hero .kicker{color:var(--v1);font-weight:600}\n.hero h2{margin:0 0 6px;font-weight:700;font-size:26px}\n.hero p{margin:0;color:var(--ink2)}\n.h2{font-weight:700;font-size:24px;margin:18px 0 2px}\n.muted{color:var(--ink2);margin:0 0 14px}\n.rows{list-style:none;margin:0;padding:0;display:grid;gap:10px}\n.rows li{padding:14px 16px;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 6px 20px -16px rgba(106,27,224,.5)}\n.rows a{display:block;color:inherit;text-decoration:none}\n.hero+.rows{grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}\n.hero+.rows li{padding:0;transition:.15s}\n.hero+.rows li:hover{transform:translateY(-2px);border-color:var(--v2)}\n.hero+.rows a{padding:16px}\n.rows b{display:block;font-weight:600}\n.rows span{display:block;color:var(--ink2);font-size:14.5px;margin-top:2px}\n.r{display:flex;justify-content:space-between;align-items:flex-start;gap:10px 14px;flex-wrap:wrap}\n.r em{font-style:normal;font-size:13px;color:#5b1fb8;background:var(--v3);padding:2px 10px;border-radius:999px;direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere}\n.form{display:grid;gap:14px;max-width:380px;margin:0 auto;padding:22px;background:#fff;border:1px solid var(--line);border-radius:var(--r);box-shadow:0 20px 50px -24px rgba(106,27,224,.5)}\nlabel{display:grid;gap:6px;font-size:14px;color:var(--ink2)}\ninput{font:inherit;padding:13px 14px;border:1px solid #d3bcf8;border-radius:12px;background:#fff;direction:ltr;color:var(--ink)}\ninput:focus{outline:3px solid rgba(139,61,255,.25);border-color:var(--v1)}\nbutton{font:inherit;font-weight:600;padding:12px 20px;border:0;border-radius:12px;color:#fff;background:linear-gradient(135deg,#a763ff,#7a2af0);cursor:pointer;min-height:46px;box-shadow:0 10px 22px -12px rgba(122,42,240,.8)}\nbutton.ghost{background:#fff;color:#6a1be0;border:1px solid var(--line);box-shadow:none}\n.err{color:#c4162a;margin:0}\n.logout{margin-top:32px}\n.pre{direction:ltr;overflow-wrap:anywhere;white-space:pre-wrap;background:var(--v3);padding:12px;border-radius:12px}\nmain,.card>p:first-child{}\n@media(max-width:520px){.card{padding:12px 12px 48px}.top{border-radius:20px;padding:18px}.top h1{font-size:24px}.hero{padding:18px}.hero h2{font-size:22px}.h2{font-size:21px}}\n\n.proj{position:relative;padding-inline-end:22px}\n.chev{position:absolute;inset-inline-end:2px;top:50%;transform:translateY(-50%);font-style:normal;font-size:26px;color:var(--v2)}\n.rows li:has(>a.proj):active{border-color:var(--v1)}\n.back{margin:14px 0 0}.back a{color:var(--v1);text-decoration:none;display:inline-flex;min-height:44px;align-items:center}\n.pj h2{font-size:23px}.pj .r{align-items:center}\n.h3{font-weight:700;font-size:18px;margin:20px 0 8px}\n.links a{display:block}.links .u{direction:ltr;text-align:left;font-size:12.5px;color:var(--v1);overflow-wrap:anywhere;margin-top:4px}\n'
app.jinja_loader = DictLoader(TEMPLATES)


@app.get("/s.css")
def css():
    return CSS, 200, {"Content-Type": "text/css; charset=utf-8"}


try:
    import watcher
    watcher.register(app)
except Exception:
    pass
