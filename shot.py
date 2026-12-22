import base64, json, os, re, sys, zlib

os.environ.setdefault("SECRET_KEY", "x" * 40)
os.environ.setdefault("ADMIN_USER", "Saad1963")
os.environ["SITE_DATA"] = open("/downloads/site_data.json", encoding="utf-8").read()

sys.path.insert(0, "/tmp/portal-app")
import app as portal  # noqa
from argon2 import PasswordHasher

PW = "shot-only-1234"
portal.ADMIN_HASH = PasswordHasher().hash(PW)

client = portal.app.test_client()
r = client.get("/login")
html = r.get_data(as_text=True)
m = re.search(r'name="csrf" value="([^"]+)"', html)
csrf = m.group(1)
r = client.post("/login", data={"username": "Saad1963", "password": PW, "csrf": csrf})
print("login", r.status_code, r.headers.get("Location"))

css = portal.CSS
# inline fonts as data URIs so the standalone file looks identical
def font_uri(w):
    data = zlib.decompress(base64.b64decode(portal.FONTS[w]))
    return "data:font/ttf;base64," + base64.b64encode(data).decode()

css = css.replace('url("/f/400.ttf")', 'url("%s")' % font_uri("400"))
css = css.replace('url("/f/700.ttf")', 'url("%s")' % font_uri("700"))

pages = {
    "home": "/overview",
    "projects": "/projects",
    "log": "/log",
    "needs": "/needs",
    "requests": "/requests",
    "recurring": "/recurring",
    "accounts": "/accounts",
    "todo": "/todo",
}
os.makedirs("/tmp/shots", exist_ok=True)
for name, path in pages.items():
    resp = client.get(path)
    body = resp.get_data(as_text=True)
    body = re.sub(r'<link rel="stylesheet"[^>]*>', "<style>%s</style>" % css, body)
    body = body.replace('<script src="/live.js" defer></script>', "")
    body = body.replace('<script src="/todo.js" defer></script>', "")
    open("/tmp/shots/%s.html" % name, "w", encoding="utf-8").write(body)
    print(name, resp.status_code, len(body))
