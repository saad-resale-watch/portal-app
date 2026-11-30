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


TEMPLATES = {'accounts.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">الحسابات</h2>\n<p class="muted">أسماء الحسابات واليوزر فقط. الباسوردات في الخزنة ومش هنا.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'log.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">سجل المنفّذ</h2>\n<p class="muted">الأحدث فوق. التوقيت بتوقيت القاهرة.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'home.html': '{% extends "_layout.html" %}\n{% block content %}\n<div class="hero"><p class="kicker">الصفحة الرئيسية</p><h2>أهلًا يا سعد</h2><p>هنا كل اللي بيشتغل باسمك: الحسابات، المهام الدورية، وسجل اللي اتعمل بالتاريخ والوقت.</p></div>\n<ul class="rows">\n<li><a href="{{ url_for(\'accounts\') }}"><b>الحسابات</b><span>أسماء الحسابات واليوزر فقط، بدون أي باسورد.</span></a></li>\n<li><a href="{{ url_for(\'recurring\') }}"><b>المهام الدورية</b><span>كل مهمة بتتكرر وتفاصيلها وميعادها.</span></a></li>\n<li><a href="{{ url_for(\'log\') }}"><b>سجل المنفّذ</b><span>اللي اتعمل بالتاريخ والوقت.</span></a></li>\n<li><a href="{{ url_for(\'projects\') }}"><b>المشاريع</b><span>المشاريع الجارية وحالة كل واحد.</span></a></li>\n<li><a href="{{ url_for(\'needs\') }}"><b>محتاجين منك</b><span>خطوات لازم تعملها بنفسك.</span></a></li>\n</ul>\n{% endblock %}\n', 'setup.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><h1>إعداد أولي</h1></div>\n{% if hash %}\n<p>الـ hash:</p>\n<pre id="hash" class="pre">{{ hash }}</pre>\n{% else %}\n<form method="post" action="{{ url_for(\'setup\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>token<input name="token" type="password" maxlength="128" required></label>\n<label>password<input name="password" type="password" maxlength="256" required></label>\n{% if msg %}<p class="err">{{ msg }}</p>{% endif %}\n<button type="submit">إنشاء hash</button>\n</form>\n{% endif %}\n{% endblock %}\n', 'projects.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المشاريع</h2>\n<p class="muted">المشاريع الجارية وحالة كل واحد.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'login.html': '{% extends "base.html" %}\n{% block body %}\n<div class="hero"><p class="kicker">دخول</p><h1>سعد حسن</h1><p>الصفحة دي خاصة.</p></div>\n<form method="post" action="{{ url_for(\'login\') }}" class="form" autocomplete="off">\n<input type="hidden" name="csrf" value="{{ csrf_token() }}">\n<label>اليوزر<input name="username" type="text" maxlength="64" required autocomplete="username" autocapitalize="none"></label>\n<label>الباسورد<input name="password" type="password" maxlength="256" required autocomplete="current-password"></label>\n{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}\n<button type="submit">دخول</button>\n</form>\n{% endblock %}\n', 'needs.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">محتاجين منك</h2>\n<p class="muted">خطوات مش هقدر أعملها بدالك لأنها محتاجة وشك أو موبايلك.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n', 'base.html': '<!doctype html>\n<html lang="ar" dir="rtl">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<meta name="robots" content="noindex, nofollow, noarchive">\n<title>سعد حسن</title>\n<link rel="stylesheet" href="{{ url_for(\'css\') }}">\n</head>\n<body>\n<main class="card">\n{% block body %}{% endblock %}\n</main>\n</body>\n</html>\n', '_layout.html': '{% extends "base.html" %}\n{% block body %}\n<header class="top"><p class="kicker">لوحة التحكم الشخصية</p><h1>سعد حسن</h1></header>\n<nav class="nav">\n{% for key, label, endpoint in [(\'home\',\'الرئيسية\',\'home\'),(\'accounts\',\'الحسابات\',\'accounts\'),(\'recurring\',\'المهام الدورية\',\'recurring\'),(\'log\',\'سجل المنفّذ\',\'log\'),(\'projects\',\'المشاريع\',\'projects\'),(\'needs\',\'محتاجين منك\',\'needs\')] %}\n<a href="{{ url_for(endpoint) }}"{% if page == key %} aria-current="page"{% endif %}>{{ label }}</a>\n{% endfor %}\n</nav>\n{% block content %}{% endblock %}\n<form method="post" action="{{ url_for(\'logout\') }}" class="logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><button type="submit" class="ghost">خروج</button></form>\n{% endblock %}\n', 'recurring.html': '{% extends "_layout.html" %}\n{% block content %}\n<h2 class="h2">المهام الدورية</h2>\n<p class="muted">كل مهمة بتتكرر وتفاصيلها.</p>\n{% if items %}\n<ul class="rows">\n{% for i in items %}\n<li><div class="r"><b>{{ i.get(\'name\') or i.get(\'service\') or i.get(\'text\') }}</b>{% if i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') %}<em>{{ i.get(\'value\') or i.get(\'username\') or i.get(\'ts\') }}</em>{% endif %}</div>{% if i.get(\'detail\') or (i.get(\'name\') and i.get(\'text\')) %}<span>{{ i.get(\'detail\') or i.get(\'text\') }}</span>{% endif %}</li>\n{% endfor %}\n</ul>\n{% else %}<p class="muted">مفيش بيانات لسه.</p>{% endif %}\n{% endblock %}\n'}
CSS = ':root{--v1:#9d4dff;--v2:#c79bff;--v3:#efe4ff;--ink:#1d0545;--ink2:#5a4a78}\n*{box-sizing:border-box}\nhtml,body{margin:0;min-height:100%}\nbody{font-family:system-ui,-apple-system,"Segoe UI",Tahoma,Arial,sans-serif;color:var(--ink);background:linear-gradient(160deg,#fff 0%,#f4ecff 40%,#d9bcff 100%);background-attachment:fixed;line-height:1.7}\n.card{max-width:760px;margin:0 auto;padding:24px 20px 40px;background:rgba(255,255,255,.88);min-height:100vh}\n.top h1,.hero h1{font-weight:400;font-size:30px;margin:0 0 4px}\n.kicker{margin:0 0 6px;font-size:12px;letter-spacing:.04em;color:#5b1fb8}\n.nav{display:flex;flex-wrap:wrap;gap:4px 18px;border-bottom:1px solid #d9c2ff;margin:12px 0 8px;background:linear-gradient(90deg,#fff,#f4ecff 50%,#fff)}\n.nav a{padding:10px 0;color:var(--ink2);text-decoration:none;min-height:44px;display:inline-flex;align-items:center}\n.nav a[aria-current=page]{color:#6a1be0;font-weight:600;box-shadow:inset 0 -2px 0 var(--v1)}\n.hero{margin:20px 0;padding:26px 22px;border-radius:20px;background:linear-gradient(135deg,#fff 0%,#efe4ff 30%,#c79bff 65%,var(--v1) 100%);box-shadow:0 0 40px rgba(157,77,255,.25)}\n.hero h2{margin:0 0 6px;font-weight:400;font-size:30px}\n.hero p{margin:0}\n.h2{font-weight:400;font-size:22px;margin:20px 0 4px}\n.muted{color:var(--ink2);margin:0 0 12px}\n.rows{list-style:none;margin:0;padding:0}\n.rows li{padding:12px 0;border-bottom:1px solid #eadcff}\n.rows a{display:block;color:inherit;text-decoration:none}\n.rows b{display:block}\n.rows span{display:block;color:var(--ink2);font-size:14px}\n.r{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}\n.r em{font-style:normal;color:#6a1be0;direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere}\n.form{display:grid;gap:14px;max-width:360px}\nlabel{display:grid;gap:6px;font-size:14px}\ninput{font:inherit;padding:12px;border:1px solid #cbb0f5;border-radius:8px;background:#fff;direction:ltr}\nbutton{font:inherit;padding:12px 18px;border:0;border-radius:8px;color:#fff;background:linear-gradient(135deg,#b57bff,var(--v1));cursor:pointer;min-height:44px}\nbutton.ghost{background:transparent;color:#6a1be0;border:1px solid #cbb0f5}\n.err{color:#c4162a;margin:0}\n.logout{margin-top:28px}\n.pre{direction:ltr;overflow-wrap:anywhere;white-space:pre-wrap;background:#f4ecff;padding:12px;border-radius:8px}\n'
app.jinja_loader = DictLoader(TEMPLATES)


@app.get("/s.css")
def css():
    return CSS, 200, {"Content-Type": "text/css; charset=utf-8"}
