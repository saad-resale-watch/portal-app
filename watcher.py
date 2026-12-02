# -*- coding: utf-8 -*-
"""Amazon Resale watcher: polls the 3rrood feed, sends Telegram alerts. Runs as a thread."""
import os, json, time, threading, traceback, html, urllib.request, urllib.error

BASE = "https://deals.3rrood.com"
LIST = BASE + "/api/stores/amazon_resale/products?page=%d&sort=recent"
TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
CHAT = os.environ.get("TELEGRAM_CHAT_ID", "834266421")
POLL = int(os.environ.get("POLL_SECONDS", "45"))
PAGES = int(os.environ.get("POLL_PAGES", "2"))
MAX_AGE = int(os.environ.get("MAX_AGE_MIN", "30")) * 60
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124 Mobile Safari/537.36",
      "Accept": "application/json", "Referer": BASE + "/store/amazon_resale"}
SELLER = "A2N2MP47XAP1MK"
status = {"started": 0, "last_ok": 0, "last_err": "", "polls": 0, "alerts": 0, "tg_err": ""}
seen = {}
_first = [True]


def _get(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def tg(method, payload):
    req = urllib.request.Request("https://api.telegram.org/bot%s/%s" % (TOKEN, method),
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        status["tg_err"] = "%s %s" % (e.code, e.read()[:120])
        return e.code
    except Exception as e:
        status["tg_err"] = str(e)[:100]
        return 0


def send(text, photo=None):
    if not TOKEN:
        return
    if photo and len(text) <= 1000:
        if tg("sendPhoto", {"chat_id": CHAT, "photo": photo, "caption": text, "parse_mode": "HTML"}) == 200:
            return
    tg("sendMessage", {"chat_id": CHAT, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True})


def e(s):
    return html.escape(str(s or ""), quote=True)


def resale_link(asin):
    return "https://www.amazon.eg/dp/%s?m=%s&smid=%s&aod=1&condition=USED" % (asin, SELLER, SELLER)


def build(kind, it, det, prev):
    price = it["price"]
    head = "🔥 <b>عرض Resale جديد</b>" if kind == "new" else "📉 <b>نزل سعر عرض Resale</b>"
    L = [head, "", "<b>%s</b>" % e((it.get("name") or "")[:120]), "🏷️ الحالة: مستعمل (Amazon Resale)"]
    if kind == "drop" and prev:
        L.append("💰 السعر دلوقتي: <b>%s ج.م</b> (كان %s)" % (format(price, ",.0f"), format(prev, ",.0f")))
    else:
        L.append("💰 السعر: <b>%s ج.م</b>" % format(price, ",.0f"))
    lo, hi, av = det.get("min"), det.get("max"), det.get("avg")
    hist = det.get("history") or []
    # real-vs-fake check based on 3rrood's own price history
    verdict = det.get("verdict") or {}
    flag = None
    if det.get("suspicious"):
        flag = "⚠️ السعر السابق غير منطقي، اتأكد قبل الشراء"
    elif verdict.get("kind") == "fake":
        flag = "⚠️ السعر اترفع قبل النزول بفترة قصيرة، الخصم مش حقيقي"
    rating = "⚪ مفيش تاريخ كفاية للحكم"
    if lo and av and len(hist) >= 3:
        if price <= lo * 1.02:
            rating = "🟢 أقل سعر اتسجل ليه"
        elif price <= av * 0.85:
            rating = "🟢 أقل من المتوسط بـ %d%%" % round((1 - price / av) * 100)
        elif price <= av * 1.05:
            rating = "🟡 قريب من متوسط سعره"
        else:
            rating = "🔴 أعلى من متوسط سعره"
    if it.get("lowest") or it.get("low90"):
        rating += " | أقل سعر في 90 يوم" if it.get("low90") else " | أقل سعر مسجل"
    L.append("📊 التقييم: " + rating)
    if flag:
        L.append(flag)
    if lo and hi and av and len(hist) >= 2:
        L.append("📈 تاريخ السعر (%d قراءة): أقل %s | متوسط %s | أعلى %s" % (
            len(hist), format(lo, ",.0f"), format(av, ",.0f"), format(hi, ",.0f")))
    import re
    m = re.search(r"/dp/([A-Z0-9]{10})", det.get("url") or "")
    if m:
        L.append("🔎 <a href='%s'>صفحة عروض الـ Resale على أمازون</a>" % e(resale_link(m.group(1))))
    elif det.get("url"):
        L.append("🔎 <a href='%s'>صفحة المنتج على أمازون</a>" % e(det["url"]))
    L.append("📋 <a href='%s/p/%s'>تاريخ السعر على 3rrood</a>" % (BASE, e(it["code"])))
    return "\n".join(L)


def poll_once():
    items = []
    for p in range(1, PAGES + 1):
        items += _get(LIST % p).get("items", [])
    now = time.time()
    for it in items:
        code, price = it.get("code"), it.get("price")
        if not code or not price or it.get("out"):
            continue
        prev = seen.get(code)
        kind = None
        if prev is None:
            if not _first[0] and now - (it.get("changed") or 0) <= MAX_AGE:
                kind = "new"
        elif price <= prev * 0.95:
            kind = "drop"
        seen[code] = price
        if kind:
            try:
                det = _get("%s/api/p/%s" % (BASE, code))
            except Exception:
                det = {}
            send(build(kind, it, det, prev), it.get("img"))
            status["alerts"] += 1
            time.sleep(1.2)
    _first[0] = False
    status["last_ok"] = now
    status["polls"] += 1


def loop():
    status["started"] = time.time()
    send("✅ <b>الراصد اشتغل على مصدر 3rrood</b>، هتوصلك هنا العروض الجديدة ونزول الأسعار مع تقييم حقيقي/وهمي.")
    while True:
        try:
            poll_once()
            status["last_err"] = ""
        except Exception as ex:
            status["last_err"] = str(ex)[:120]
            traceback.print_exc()
        time.sleep(POLL)


NOTIFY_KEY = os.environ.get("NOTIFY_KEY", "")
_sent = {}


def register(app):
    from flask import request, jsonify
    import hmac

    @app.route("/_n", methods=["POST", "OPTIONS"])
    def _notify():
        cors = {"Access-Control-Allow-Origin": "https://deals.3rrood.com",
                "Access-Control-Allow-Headers": "Content-Type, X-Key",
                "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin"}
        if request.method == "OPTIONS":
            return "", 204, cors
        k = request.headers.get("X-Key", "")
        if not NOTIFY_KEY or not hmac.compare_digest(k.encode(), NOTIFY_KEY.encode()):
            return "no", 403, cors
        d = request.get_json(silent=True) or {}
        it = d.get("item") or {}
        det = d.get("det") or {}
        kind = d.get("kind") or "new"
        if d.get("test"):
            send("✅ <b>اختبار:</b> الراصد متصل وبيبعت على تليجرام.")
            return jsonify(ok=True, test=True), 200, cors
        code, price = it.get("code"), it.get("price")
        if not code or not price:
            return jsonify(ok=False), 400, cors
        if _sent.get(code) == price:
            return jsonify(ok=True, dup=True), 200, cors
        _sent[code] = price
        send(build(kind, it, det, d.get("prev")), it.get("img"))
        status["alerts"] += 1
        return jsonify(ok=True), 200, cors
