
[views.py](https://github.com/user-attachments/files/35573008/views.py)
"""HTML rendering. Every value that comes from users or the database is escaped."""
import json
import time
from html import escape
from urllib[app.py](https://github.com/user-attachments/files/35573011/app.py).parse import urlencode

import store

"""Nila fashion store: local server. Run `python app.py`, then open http://127.0.0.1:8000"""
import hmac
import json
import os
import re
import secrets
import threading
import time
import webbrowser
from email import policy
from email.parser import BytesParser
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import store
import views

HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", 8000))
BASE = f"http://{HOST}:{PORT}"
SESSIONS = {}
TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".jpg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}


class Shop(BaseHTTPRequestHandler):
    sid = ""

    # ----- helpers -----
    def session(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        sid = jar["sid"].value if "sid" in jar else ""
        if sid not in SESSIONS:
            sid = secrets.token_urlsafe(24)
            SESSIONS[sid] = {"cart": {}, "csrf": secrets.token_urlsafe(24), "admin": False}
        self.sid = sid
        return SESSIONS[sid]

    def send(self, body, status=200, kind="text/html; charset=utf-8", location=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if self.sid:
            self.send_header("Set-Cookie", f"sid={self.sid}; Path=/; HttpOnly; SameSite=Lax")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location):
        self.send("", 303, location=location)

    def not_found(self, session):
        self.send(views.not_found(session), 404)

    def form(self):
        """Parses urlencoded or multipart bodies into (fields, files). None if too large."""
        length = store.number(self.headers.get("Content-Length"))
        if length > store.MAX_IMAGE + 50_000:
            return None
        body, kind = self.rfile.read(length), self.headers.get("Content-Type", "")
        if not kind.startswith("multipart/form-data"):
            return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}, {}
        message = BytesParser(policy=policy.default).parsebytes(b"Content-Type: " + kind.encode() + b"\r\n\r\n" + body)
        fields, files = {}, {}
        for part in message.iter_parts():
            name = part.get_param("name", header="content-disposition")
            data = part.get_payload(decode=True) or b""
            if part.get_filename() is None:
                fields[name] = data.decode("utf-8", "replace")
            else:
                files[name] = data
        return fields, files

    def static_file(self, path):
        folder, name = path.strip("/").split("/", 1)
        # A strict file-name pattern rules out path traversal.
        if not re.fullmatch(r"[a-z0-9]+\.(css|js|jpg|png|webp)", name):
            return self.send("not found", 404)
        file = (store.ROOT / "static" if folder == "static" else store.UPLOADS) / name
        if not file.is_file():
            return self.send("not found", 404)
        self.send(file.read_bytes(), kind=TYPES[file.suffix])

    # ----- GET -----
    def do_GET(self):
        url = urlsplit(self.path)
        path, args = url.path, {k: v[0] for k, v in parse_qs(url.query).items()}
        if path.startswith(("/static/", "/uploads/")):
            return self.static_file(path)
        session = self.session()
        if path == "/":
            return self.send(views.home(session, BASE))
        if path == "/shop":
            return self.send(views.listing(session, args))
        if path.startswith("/product/") and (p := store.product(store.number(path[9:]))):
            return self.send(views.product(session, p, BASE, "reviewed" in args))
        if path == "/cart":
            return self.send(views.checkout(session))
        if path == "/cart/drawer":
            return self.send(views.drawer(session))
        if path == "/admin":
            return self.send(views.admin(session))
        if path == "/robots.txt":
            return self.send(f"User-agent: *\nDisallow: /cart\nSitemap: {BASE}/sitemap.xml\n", kind="text/plain")
        if path == "/sitemap.xml":
            urls = "".join(f"<url><loc>{BASE}/product/{p['id']}</loc></url>" for p in store.products())
            return self.send('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                             f"{urls}</urlset>", kind="application/xml")
        self.not_found(session)

    # ----- POST -----
    def do_POST(self):
        session, path = self.session(), urlsplit(self.path).path
        parsed = self.form()
        if parsed is None:
            return self.send("فایل بزرگ‌تر از حد مجاز است (۵ مگابایت).", 413)
        form, files = parsed
        if not hmac.compare_digest(form.get("csrf", "").encode(), session["csrf"].encode()):
            return self.send("نشست منقضی شده است. صفحه را تازه کنید.", 403)

        if path.startswith("/cart/"):
            return self.cart_action(session, path, form)
        if path == "/order":
            order_id, error = store.place_order(session["cart"], form)
            return self.send(views.checkout(session, error) if error else views.ordered(session, order_id))
        if path == "/review" and (p := store.product(store.number(form.get("id")))):
            author, text = form.get("author", "").strip()[:60], form.get("body", "").strip()[:600]
            rating = store.number(form.get("rating"))
            if author and text and 1 <= rating <= 5:
                store.query("INSERT INTO reviews(product_id,author,rating,body) VALUES(?,?,?,?)", (p["id"], author, rating, text))
            return self.redirect(f"/product/{p['id']}?reviewed=1")
        if path == "/admin/login":
            return self.login(session, form.get("password", ""))
        if path.startswith("/admin/") and session["admin"]:
            return self.admin_action(session, path, form, files)
        self.not_found(session)

    def cart_action(self, session, path, form):
        cart, message = session["cart"], ""
        pid, size = store.number(form.get("id")), form.get("size")
        p = store.product(pid)
        if path == "/cart/add" and p and size in store.SIZES:
            if sum(q for (i, _), q in cart.items() if i == pid) < p["stock"]:
                cart[pid, size] = cart.get((pid, size), 0) + 1
            else:
                message = "بیشتر از موجودی نمی‌توان افزود."
        elif path == "/cart/remove":
            cart.pop((pid, size), None)
        if "application/json" in self.headers.get("Accept", ""):
            payload = {"count": sum(cart.values()), "html": views.drawer(session, message)}
            return self.send(json.dumps(payload), kind="application/json")
        self.redirect("/cart")

    def login(self, session, password):
        saved = store.setting("password")
        if saved is None:
            if len(password) < 8:
                return self.send(views.admin(session, "رمز باید حداقل ۸ نویسه باشد."))
            store.set_setting("password", store.hash_password(password))
        elif not hmac.compare_digest(store.hash_password(password, saved.split("$")[0]), saved):
            time.sleep(1)  # slows down guessing
            return self.send(views.admin(session, "رمز درست نیست."))
        session["admin"] = True
        self.redirect("/admin")

    def admin_action(self, session, path, form, files):
        pid = store.number(form.get("id"))
        price, stock = store.number(form.get("price")), store.number(form.get("stock"), -1)
        image = None
        if files.get("image"):
            image = store.save_image(files["image"])
            if image is None:
                return self.send(views.admin(session, "عکس باید JPG، PNG یا WebP و کمتر از ۵ مگابایت باشد."))

        if path == "/admin/approve":
            store.query("UPDATE reviews SET approved=1 WHERE id=?", (pid,))
        elif path == "/admin/sale":
            days = min(store.number(form.get("days")), 60)
            store.set_setting("sale_end", str(int(time.time()) + days * 86400) if days else "0")
        elif price <= 0 or stock < 0:
            return self.send(views.admin(session, "قیمت و موجودی باید عدد درست باشند."))
        elif path == "/admin/product":
            old = store.number(form.get("old_price"))
            store.query("UPDATE products SET price=?, old_price=?, stock=?, image=COALESCE(?, image) WHERE id=?",
                        (price, old if old > price else 0, stock, image, pid))
        elif path == "/admin/add" and form.get("category") in store.CATEGORIES and form.get("name", "").strip():
            color = form.get("color", "")
            store.query("INSERT INTO products(name,category,price,old_price,color,badge,stock,description,image)"
                        " VALUES(?,?,?,0,?,'جدید',?,?,?)",
                        (form["name"].strip()[:100], form["category"], price,
                         color if re.fullmatch(r"#[0-9a-fA-F]{6}", color) else "#7b3f6e",
                         stock, form.get("description", "").strip()[:2000], image or ""))
        self.redirect("/admin")


if __name__ == "__main__":
    store.init()
    server = ThreadingHTTPServer((HOST, PORT), Shop)
    print(f"Shop:  {BASE}\nAdmin: {BASE}/admin\nClose this window to stop.")
    if not os.environ.get("NO_BROWSER"):
        threading.Timer(1, webbrowser.open, [BASE]).start()
    server.serve_forever()
FA = str.maketrans("0123456789,", "۰۱۲۳۴۵۶۷۸۹٬")
ICONS = {
    "search": "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
    "bag": "M5 8h14l-1 13H6zM9 10V7a3 3 0 0 1 6 0v3",
    "heart": "M12 20S4 15 4 9.500A4.500 4.500 0 0 1 12 7a4.500 4.500 0 0 1 8 2.500C20 15 12 20 12 20z",
    "user": "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4 21c1-6 15-6 16 0",
    "moon": "M20 14.500A8 8 0 0 1 9.500 4a8 8 0 1 0 10.500 10.500z",
    "home": "M4 11l8-7 8 7v9H4z",
    "grid": "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
    "shield": "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM8.500 12l2.500 2.500 4.500-5",
    "return": "M4 12a8 8 0 1 0 2.500-6M6 2v4.500h4.500",
    "truck": "M3 6h11v10H3zM14 10h4l3 3v3h-7M7 19h.010M17 19h.010",
    "lock": "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
    "chat": "M4 5h16v11H9l-5 4z",
    "close": "M6 6l12 12M18 6L6 18",
}


def icon(name):
    return f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="{ICONS[name]}"/></svg>'


def fa(value):
    return str(value).translate(FA)


def money(value):
    return f'{f"{value:,}".translate(FA)} <small>تومان</small>'


def csrf(session):
    return f'<input type="hidden" name="csrf" value="{session["csrf"]}">'


# ---------- product artwork (used until a real photo is uploaded) ----------
GARMENTS = {
    "پالتو": ("M118 62C132 56 140 48 143 40L160 52L177 40C180 48 188 56 202 62C232 70 244 82 250 108L278 262L246 270L222 158C220 200 232 290 242 356C190 368 130 368 78 356C88 290 100 200 98 158L74 270L42 262L70 108C76 82 88 70 118 62Z",
             '<path class="line" d="M143 40L136 96L160 150L184 96L177 40M160 150V362M101 214H132M188 214H219"/><circle cx="171" cy="178" r="4"/><circle cx="171" cy="212" r="4"/><circle cx="171" cy="246" r="4"/>'),
    "پیراهن": ("M122 44L140 42C144 62 176 62 180 42L198 44L214 96C204 112 196 134 194 154C214 210 244 296 256 352C200 372 120 372 64 352C76 296 106 210 126 154C124 134 116 112 106 96Z",
               '<path class="line" d="M126 154C150 164 170 164 194 154M138 166C128 230 112 300 102 358M166 166C170 240 180 310 188 364M184 164C202 226 220 290 230 354"/>'),
    "بافت": ("M118 70C132 66 138 60 142 54C152 70 168 70 178 54C182 60 188 66 202 70C240 82 252 102 258 134L284 270L248 278L222 170V306H98V170L72 278L36 270L62 134C68 102 80 82 118 70Z",
             '<path class="line" d="M142 54C152 78 168 78 178 54M98 288H222M110 288V306M126 288V306M142 288V306M158 288V306M174 288V306M190 288V306M206 288V306M42 250L76 258M278 250L244 258"/>'),
    "شلوار": ("M108 48H212C218 70 222 96 224 128L238 362H180L160 156L140 362H82L96 128C98 96 102 70 108 48Z",
              '<path class="line" d="M107 70H213M160 70V156M110 76C116 102 128 112 146 112M210 76C204 102 192 112 174 112M112 150L110 356M208 150L210 356"/>'),
}


def garment(category, color):
    path, details = GARMENTS[category]
    return (f'<svg class="garment" viewBox="0 0 320 400" aria-hidden="true"><ellipse class="shadow" cx="160" cy="378" rx="104" ry="9"/>'
            f'<path d="{path}" fill="{escape(color)}"/><path d="{path}" fill="url(#shade)"/>{details}</svg>')


DEFS = ('<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs><linearGradient id="shade" x1="0" x2="1">'
        '<stop offset="0" stop-color="#000" stop-opacity=".22"/><stop offset=".35" stop-color="#fff" stop-opacity=".16"/>'
        '<stop offset=".7" stop-color="#000" stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity=".28"/></linearGradient></defs></svg>')


def viewer(category, color):
    """A 3D stage; the drawing inside is the fallback when WebGL is unavailable."""
    return f'<div class="viewer" data-model="{escape(category)}" data-color="{escape(color)}">{garment(category, color)}</div>'


def picture(p, eager=False):
    if p["image"]:
        loading = "eager" if eager else "lazy"
        return f'<img class="photo" src="/uploads/{escape(p["image"])}" alt="{escape(p["name"])}" width="600" height="750" loading="{loading}">'
    return garment(p["category"], p["color"])


def discount(p):
    return round(100 - p["price"] * 100 / p["old_price"]) if p["old_price"] > p["price"] else 0


def card(session, p):
    off = discount(p)
    old = f'<s>{money(p["old_price"])}</s>' if off else ""
    badge = f'{fa(off)}٪ تخفیف' if off else escape(p["badge"] or "")
    sizes = "".join(f'<button name="size" value="{s}" aria-label="افزودن سایز {s}">{s}</button>' for s in store.SIZES)
    quick = (f'<form class="quick" method="post" action="/cart/add" data-cart>{csrf(session)}<input type="hidden" name="id" value="{p["id"]}">'
             f'<span>افزودن سریع</span><div>{sizes}</div></form>') if p["stock"] else '<p class="quick">ناموجود</p>'
    return f"""<article class="card reveal">
<div class="media"><a href="/product/{p['id']}" aria-label="{escape(p['name'])}">{picture(p)}</a>
{f'<span class="badge">{badge}</span>' if badge else ''}
<button class="fav" data-fav="{p['id']}" aria-pressed="false" aria-label="علاقه‌مندی">{icon('heart')}</button>{quick}</div>
<a class="info" href="/product/{p['id']}"><span class="cat">{escape(p['category'])}</span><h3>{escape(p['name'])}</h3>
<p class="price"><b>{money(p['price'])}</b>{old}</p></a></article>"""


def grid(session, items):
    if not items:
        return '<div class="empty"><h3>چیزی پیدا نشد</h3><p>واژه دیگری امتحان کنید.</p><a class="btn" href="/shop">دیدن همه</a></div>'
    return '<div class="grid">' + "".join(card(session, p) for p in items) + "</div>"


def drawer(session, message=""):
    lines = store.cart_lines(session["cart"])
    subtotal, _, _ = store.totals(lines)
    note = f'<p class="note" role="alert">{escape(message)}</p>' if message else ""
    if not lines:
        return note + '<div class="empty"><h3>سبد شما خالی است</h3><a class="btn" href="/shop">شروع خرید</a></div>'
    rows = "".join(f"""<li><div class="thumb">{picture(p)}</div><div><b>{escape(p['name'])}</b><span>سایز <bdi>{size}</bdi>، تعداد {fa(qty)}</span><span>{money(p['price'] * qty)}</span></div>
<form method="post" action="/cart/remove" data-cart>{csrf(session)}<input type="hidden" name="id" value="{p['id']}"><input type="hidden" name="size" value="{size}"><button class="link">حذف</button></form></li>"""
                   for p, size, qty in lines)
    left = store.FREE_SHIPPING - subtotal
    progress = min(100, subtotal * 100 // store.FREE_SHIPPING)
    hint = f"{money(left)} تا ارسال رایگان" if left > 0 else "ارسال این سفارش رایگان است"
    return f"""{note}<p class="ship">{hint}</p><progress max="100" value="{progress}">{progress}</progress><ul class="lines">{rows}</ul>
<div class="total"><span>جمع سبد</span><b>{money(subtotal)}</b></div><a class="btn wide" href="/cart">تکمیل خرید</a>"""


def layout(session, title, body, head="", page_class=""):
    count = sum(session["cart"].values())
    mega = "".join(f'<a href="/shop?{urlencode({"cat": c})}">{garment(c, color)}<b>{c}</b></a>'
                   for c, color in zip(store.CATEGORIES, ["#7b3f6e", "#a8435f", "#6c7aa8", "#3f3a4a"]))
    return f"""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} | نیلا</title><meta name="description" content="{escape(title)}؛ فروشگاه پوشاک زنانه نیلا">
<meta property="og:title" content="{escape(title)} | نیلا"><meta name="theme-color" content="#2b1230">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;500;700;900&display=swap">
<link rel="stylesheet" href="/static/style.css">{head}<script src="/static/app.js" defer></script><script src="/static/viewer3d.js" defer></script></head>
<body class="{page_class}">{DEFS}<a class="skip" href="#main">پرش به محتوا</a>
<div class="announce">ارسال رایگان برای خرید بالای {money(store.FREE_SHIPPING)}</div>
<header class="top"><div class="bar"><a class="logo" href="/">نیلا<i>NILA</i></a>
<nav class="menu"><div class="has-mega"><a href="/shop">دسته‌بندی‌ها</a><div class="mega">{mega}</div></div><a href="/shop?sort=new">تازه‌ها</a><a href="/shop?sale=1">حراج</a></nav>
<form class="search" action="/shop" role="search">{icon('search')}<input type="search" name="q" aria-label="جستجو" placeholder="دنبال چه چیزی هستید؟"></form>
<button class="iconbtn" data-theme aria-label="تم تیره یا روشن">{icon('moon')}</button>
<a class="iconbtn" href="/shop?wish=1" data-wishlink aria-label="علاقه‌مندی‌ها">{icon('heart')}</a>
<a class="iconbtn" href="/admin" aria-label="مدیریت">{icon('user')}</a>
<a class="iconbtn" href="/cart" data-open aria-label="سبد خرید">{icon('bag')}<em data-count>{fa(count) if count else ""}</em></a></div></header>
<main id="main">{body}</main>
<footer><div class="cols"><div><a class="logo" href="/">نیلا<i>NILA</i></a><p>پوشاک زنانه با برش ساده و دوخت دقیق.</p></div>
<div><h4>فروشگاه</h4>{''.join(f'<a href="/shop?{urlencode({"cat": c})}">{c}</a>' for c in store.CATEGORIES)}</div>
<div><h4>تماس</h4><p>[شماره پشتیبانی]<br>[نشانی فروشگاه]<br>[اینستاگرام و تلگرام]</p></div>
<div><h4>اعتماد</h4><p class="seals"><span>جای نماد اعتماد</span><span>جای نشان درگاه</span></p></div></div>
<p class="legal">نسخه نمایشی: پرداخت و پیامک واقعی انجام نمی‌شود.</p></footer>
<dialog class="drawer" aria-label="سبد خرید"><div class="drawer-head"><h2>سبد خرید</h2><button class="iconbtn" data-close aria-label="بستن">{icon('close')}</button></div><div data-drawer></div></dialog>
<details class="chat"><summary aria-label="پشتیبانی">{icon('chat')}</summary><div><b>پشتیبانی نیلا</b><p>برای راهنمای سایز یا پیگیری سفارش با ما تماس بگیرید: [شماره پشتیبانی]</p></div></details>
<nav class="bottom"><a href="/">{icon('home')}خانه</a><a href="/shop">{icon('grid')}فروشگاه</a><a href="/cart" data-open>{icon('bag')}سبد</a><a href="/shop?wish=1" data-wishlink>{icon('heart')}علاقه‌مندی</a></nav>
</body></html>"""


def home(session, base):
    items = store.products()
    sale_end = store.number(store.setting("sale_end"))
    countdown = ""
    if sale_end > time.time():
        units = "".join(f"<span><b data-{u}>۰</b>{label}</span>" for u, label in
                        [("d", "روز"), ("h", "ساعت"), ("m", "دقیقه"), ("s", "ثانیه")])
        countdown = f"""<section class="sale reveal"><div><span class="eyebrow">فرصت محدود</span><h2>حراج منتخب زمستانه</h2><a class="btn light" href="/shop?sale=1">دیدن تخفیف‌ها</a></div>
<div class="clock" data-end="{sale_end}" role="timer">{units}</div></section>"""
    trust = "".join(f'<div class="reveal">{icon(i)}<div><b>{t}</b><span>{s}</span></div></div>' for i, t, s in [
        ("truck", "ارسال سریع", "به سراسر کشور"), ("return", "۷ روز بازگشت", "طبق شرایط فروشگاه"),
        ("shield", "ضمانت اصالت", "کنترل کیفیت پیش از ارسال"), ("lock", "پرداخت امن", "درگاه معتبر بانکی")])
    tiles = "".join(f'<a class="tile reveal t{n}" href="/shop?{urlencode({"cat": c})}">{garment(c, color)}<span><b>{c}</b>مشاهده</span></a>'
                    for n, (c, color) in enumerate(zip(store.CATEGORIES, ["#7b3f6e", "#a8435f", "#6c7aa8", "#3f3a4a"])))
    looks = [("بافت", "#6c7aa8", "لایه اول", "نرمی کنار پوست", "پایه‌ای گرم و سبک که تنها هم کامل است."),
             ("شلوار", "#3f3a4a", "لایه دوم", "خط صاف و آرام", "قد و برشی که با هر کفشی می‌نشیند."),
             ("پالتو", "#7b3f6e", "لایه سوم", "امضای زمستان", "پالتویی بلند که کل استایل را جمع می‌کند.")]
    visuals = viewer(looks[0][0], looks[0][1])
    steps = "".join(f'<div class="step" data-step="{n}" data-look="{c}" data-color="{color}"><span class="eyebrow">{e}</span><h3>{t}</h3><p>{d}</p><a href="/shop?{urlencode({"cat": c})}">خرید {c} ←</a></div>'
                    for n, (c, color, e, t, d) in enumerate(looks))
    reviews = store.query("SELECT author, rating, body FROM reviews WHERE approved=1 ORDER BY id DESC LIMIT 3")
    quotes = "".join(f'<blockquote class="reveal"><span>{"★" * r["rating"]}</span><p>{escape(r["body"])}</p><cite>{escape(r["author"])}</cite></blockquote>' for r in reviews)
    schema = json.dumps({"@context": "https://schema.org", "@type": "ClothingStore", "name": "نیلا", "url": base}, ensure_ascii=False)
    picks = "".join(f'<button data-pick="{c}" data-color="{color}" aria-pressed="{str(c == "پالتو").lower()}"><i style="background:{color}"></i>{c}</button>'
                    for c, color in zip(store.CATEGORIES, ["#7b3f6e", "#a8435f", "#6c7aa8", "#4a4458"]))
    body = f"""<section class="hero"><div class="orb o1"></div><div class="orb o2"></div>
<div class="hero-text"><span class="eyebrow">کالکشن زمستان ۱۴۰۵</span><h1>گرم بپوش،<br><em>سبک</em> بمان.</h1>
<p>پالتو، بافت و پیراهن‌هایی با برش ساده، برای روزهایی که می‌خواهید بی‌تکلف و آراسته باشید.</p>
<div class="actions"><a class="btn" href="/shop">خرید کالکشن</a><a class="btn ghost" href="#story">استایل لایه‌ای</a></div></div>
<div class="hero-3d"><div class="halo"></div><div class="ring r1"></div><div class="ring r2"></div>{viewer('پالتو', '#7b3f6e')}
<div class="picks">{picks}</div><span class="hint">بکشید تا بچرخد · اسکرول کنید</span></div></section>
<section class="trust">{trust}</section>
<section class="wrap"><div class="head"><h2>خرید بر اساس دسته</h2><a href="/shop">همه محصولات</a></div><div class="tiles">{tiles}</div></section>
<section class="wrap"><div class="head"><h2>تازه رسیده‌ها</h2><a href="/shop">مشاهده همه</a></div>{grid(session, items[:8])}</section>
{countdown}
<section class="story wrap" id="story"><div class="stage">{visuals}</div><div class="steps">{steps}</div></section>
{f'<section class="wrap"><div class="head"><h2>از زبان خریداران</h2></div><div class="quotes">{quotes}</div></section>' if quotes else ''}"""
    head = f'<link rel="canonical" href="{base}/"><script type="application/ld+json">{schema}</script>'
    return layout(session, "پوشاک زنانه", body, head, "home")


def listing(session, args):
    category, search, sort = args.get("cat", ""), args.get("q", "")[:60], args.get("sort", "new")
    items = store.products(category, search, sort)
    if args.get("sale"):
        items = [p for p in items if discount(p)]
    wish = ' data-wishlist' if args.get("wish") else ""
    title = "علاقه‌مندی‌ها" if args.get("wish") else "حراج" if args.get("sale") else category or (f"جستجوی «{search}»" if search else "همه محصولات")
    chips = f'<a class="chip{"" if category else " on"}" href="/shop">همه</a>' + "".join(
        f'<a class="chip{" on" if c == category else ""}" href="/shop?{urlencode({"cat": c})}">{c}</a>' for c in store.CATEGORIES)
    options = "".join(f'<option value="{v}"{" selected" if v == sort else ""}>{t}</option>'
                      for v, t in [("new", "جدیدترین"), ("low", "ارزان‌ترین"), ("high", "گران‌ترین")])
    hidden = "".join(f'<input type="hidden" name="{k}" value="{escape(v)}">' for k, v in args.items() if k in ("cat", "q", "sale", "wish"))
    body = f"""<div class="wrap"><nav class="crumbs"><a href="/">خانه</a> / {escape(title)}</nav><h1 class="title">{escape(title)}</h1>
<div class="toolbar"><div class="chips">{chips}</div><form>{hidden}<select name="sort" aria-label="مرتب‌سازی" data-submit>{options}</select><noscript><button>اعمال</button></noscript></form></div>
<div{wish}>{grid(session, items)}</div></div>"""
    return layout(session, title, body, '<meta name="robots" content="noindex,follow">' if len(args) > ("cat" in args) else "")


def product_media(p):
    stage = viewer(p["category"], p["color"])
    if not p["image"]:
        return f'<div class="pdp-media show3d">{stage}<span class="hint">مدل سه‌بعدی نمایشی · بکشید تا بچرخد</span></div>'
    return (f'<div class="pdp-media"><div class="gallery" data-zoom>{picture(p, True)}</div>{stage}'
            '<button class="toggle3d" data-toggle3d>نمای سه‌بعدی</button></div>')


def product(session, p, base, reviewed=False):
    off = discount(p)
    old = f'<s>{money(p["old_price"])}</s><span class="off">{fa(off)}٪</span>' if off else ""
    sizes = "".join(f'<label><input type="radio" name="size" value="{s}" required><span>{s}</span></label>' for s in store.SIZES)
    buy = (f'<form method="post" action="/cart/add" data-cart>{csrf(session)}<input type="hidden" name="id" value="{p["id"]}">'
           f'<fieldset class="sizes"><legend>سایز را انتخاب کنید</legend>{sizes}</fieldset><button class="btn wide">افزودن به سبد</button></form>'
           if p["stock"] else '<p class="note">این محصول فعلاً ناموجود است.</p>')
    low = f'<p class="low">فقط {fa(p["stock"])} عدد در انبار مانده</p>' if 0 < p["stock"] <= 5 else ""
    reviews = store.query("SELECT * FROM reviews WHERE product_id=? AND approved=1 ORDER BY id DESC", (p["id"],))
    shown = "".join(f'<blockquote><span>{"★" * r["rating"]}</span><p>{escape(r["body"])}</p><cite>{escape(r["author"])}</cite></blockquote>' for r in reviews)
    related = [x for x in store.products() if x["id"] != p["id"]]
    related.sort(key=lambda x: x["category"] != p["category"])
    data = {"@context": "https://schema.org", "@type": "Product", "name": p["name"], "description": p["description"],
            "offers": {"@type": "Offer", "priceCurrency": "IRR", "price": p["price"] * 10,
                       "availability": "https://schema.org/" + ("InStock" if p["stock"] else "OutOfStock")}}
    if p["image"]:
        data["image"] = f'{base}/uploads/{p["image"]}'
    schema = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    options = "".join(f'<option value="{n}">{fa(n)} ستاره</option>' for n in range(5, 0, -1))
    thanks = '<p class="note">ممنون! نظر شما پس از تأیید نمایش داده می‌شود.</p>' if reviewed else ""
    body = f"""<div class="wrap"><nav class="crumbs"><a href="/">خانه</a> / <a href="/shop?{urlencode({'cat': p['category']})}">{escape(p['category'])}</a> / {escape(p['name'])}</nav>
<section class="pdp">{product_media(p)}
<div class="buy"><span class="cat">{escape(p['category'])}</span><h1>{escape(p['name'])}</h1><p class="price big"><b>{money(p['price'])}</b>{old}</p>{low}{buy}
<button class="btn ghost wide" data-fav="{p['id']}" aria-pressed="false">{icon('heart')} علاقه‌مندی</button>
<details open><summary>توضیحات</summary><p>{escape(p['description'] or '')}</p></details>
<details><summary>راهنمای سایز</summary><p>[جدول دور سینه، کمر و باسن هر سایز را اینجا وارد کنید]</p></details>
<details><summary>ارسال و بازگشت</summary><p>۷ روز فرصت بازگشت طبق شرایط فروشگاه.</p></details></div></section>
<section class="reviews"><h2>نظر خریداران</h2>{thanks}<div class="quotes">{shown or '<p>اولین نظر را شما بنویسید.</p>'}</div>
<form class="stack" method="post" action="/review">{csrf(session)}<input type="hidden" name="id" value="{p['id']}"><input name="author" placeholder="نام" aria-label="نام" required maxlength="60">
<select name="rating" aria-label="امتیاز">{options}</select><textarea name="body" placeholder="تجربه خود را بنویسید" aria-label="نظر" required maxlength="600"></textarea><button class="btn ghost">ثبت نظر</button></form></section>
<div class="head"><h2>شاید بپسندید</h2></div>{grid(session, related[:4])}</div>"""
    head = f'<link rel="canonical" href="{base}/product/{p["id"]}"><script type="application/ld+json">{schema}</script>'
    return layout(session, p["name"], body, head)


def checkout(session, error=""):
    lines = store.cart_lines(session["cart"])
    noindex = '<meta name="robots" content="noindex">'
    if not lines:
        body = '<div class="wrap"><div class="empty"><h1>سبد شما خالی است</h1><a class="btn" href="/shop">شروع خرید</a></div></div>'
        return layout(session, "سبد خرید", body, noindex)
    subtotal, shipping, total = store.totals(lines)
    rows = "".join(f"""<li><div class="thumb">{picture(p)}</div><div><b>{escape(p['name'])}</b><span>سایز <bdi>{size}</bdi>، تعداد {fa(qty)}</span><span>{money(p['price'] * qty)}</span></div>
<form method="post" action="/cart/remove">{csrf(session)}<input type="hidden" name="id" value="{p['id']}"><input type="hidden" name="size" value="{size}"><button class="link">حذف</button></form></li>"""
                   for p, size, qty in lines)
    note = f'<p class="note" role="alert">{escape(error)}</p>' if error else ""
    body = f"""<div class="wrap"><h1 class="title">تکمیل خرید</h1>{note}<div class="checkout"><form class="panel stack" method="post" action="/order">{csrf(session)}
<h2>مشخصات گیرنده</h2><label>موبایل<input name="phone" inputmode="tel" autocomplete="tel" placeholder="۰۹…" required></label>
<label>نام و نام خانوادگی<input name="name" autocomplete="name" required maxlength="80"></label>
<label>نشانی کامل<textarea name="address" autocomplete="street-address" required maxlength="500"></textarea></label>
<button class="btn wide">ثبت سفارش آزمایشی</button></form>
<aside class="panel"><h2>خلاصه سفارش</h2><ul class="lines">{rows}</ul><div class="total"><span>جمع</span><span>{money(subtotal)}</span></div>
<div class="total"><span>ارسال</span><span>{money(shipping) if shipping else 'رایگان'}</span></div><div class="total big"><span>مبلغ نهایی</span><b>{money(total)}</b></div></aside></div></div>"""
    return layout(session, "تکمیل خرید", body, noindex)


def ordered(session, order_id):
    body = f'<div class="wrap"><div class="empty"><h1>سفارش شما ثبت شد</h1><p>شماره سفارش: {fa(order_id)}. این نسخه نمایشی است و پولی دریافت نشد.</p><a class="btn" href="/">بازگشت به خانه</a></div></div>'
    return layout(session, "سفارش ثبت شد", body, '<meta name="robots" content="noindex">')


def not_found(session):
    return layout(session, "پیدا نشد", f'<div class="wrap"><div class="empty"><h1>این صفحه پیدا نشد</h1><a class="btn" href="/shop">دیدن محصولات</a></div></div>')


def admin(session, message=""):
    note = f'<p class="note" role="alert">{escape(message)}</p>' if message else ""
    noindex = '<meta name="robots" content="noindex,nofollow">'
    if not session["admin"]:
        label = "یک رمز تازه برای مدیر بسازید (حداقل ۸ نویسه)" if store.setting("password") is None else "رمز مدیر"
        body = f'<div class="wrap narrow">{note}<form class="panel stack" method="post" action="/admin/login">{csrf(session)}<h1>ورود مدیر</h1><label>{label}<input type="password" name="password" required></label><button class="btn">ورود</button></form></div>'
        return layout(session, "ورود مدیر", body, noindex)
    orders = store.query("SELECT * FROM orders ORDER BY id DESC LIMIT 50")
    items = store.products()
    pending = store.query("SELECT * FROM reviews WHERE approved=0")
    stats = "".join(f'<div class="panel"><span>{label}</span><b>{value}</b></div>' for label, value in [
        ("تعداد سفارش", fa(store.query("SELECT COUNT(*) FROM orders")[0][0])),
        ("جمع سفارش‌ها", money(store.query("SELECT COALESCE(SUM(total),0) FROM orders")[0][0])),
        ("محصولات", fa(len(items))), ("رو به اتمام", fa(sum(p["stock"] <= 3 for p in items)))])
    order_rows = "".join(f'<tr><td>{fa(o["id"])}</td><td>{escape(o["name"])}<br><bdi>{escape(o["phone"])}</bdi><br>{escape(o["address"])}</td><td>{escape(o["items"])}</td><td>{money(o["total"])}</td></tr>'
                         for o in orders) or '<tr><td colspan="4">هنوز سفارشی نیست.</td></tr>'
    product_rows = "".join(f"""<form class="row" method="post" action="/admin/product" enctype="multipart/form-data">{csrf(session)}<input type="hidden" name="id" value="{p['id']}">
<div class="thumb">{picture(p)}</div><b>{escape(p['name'])}</b><label>قیمت<input name="price" value="{p['price']}"></label><label>قیمت قبل<input name="old_price" value="{p['old_price']}"></label>
<label>موجودی<input name="stock" value="{p['stock']}"></label><label>عکس<input type="file" name="image" accept="image/jpeg,image/png,image/webp"></label><button class="btn ghost">ذخیره</button></form>""" for p in items)
    review_rows = "".join(f'<form class="row" method="post" action="/admin/approve">{csrf(session)}<input type="hidden" name="id" value="{r["id"]}"><p><b>{escape(r["author"])}</b>: {escape(r["body"])}</p><button class="btn ghost">تأیید</button></form>'
                          for r in pending) or "<p>نظری در صف نیست.</p>"
    options = "".join(f"<option>{c}</option>" for c in store.CATEGORIES)
    body = f"""<div class="wrap"><h1 class="title">پنل مدیریت</h1>{note}<div class="stats">{stats}</div>
<section class="panel"><h2>سفارش‌ها</h2><div class="scroll"><table><tr><th>شماره</th><th>گیرنده</th><th>اقلام</th><th>مبلغ</th></tr>{order_rows}</table></div></section>
<section class="panel"><h2>محصولات و عکس‌ها</h2><p>عکس عمودی (نسبت ۴ به ۵)، ترجیحاً با پس‌زمینه ساده یا شفاف.</p>{product_rows}</section>
<section class="panel"><h2>محصول جدید</h2><form class="stack" method="post" action="/admin/add" enctype="multipart/form-data">{csrf(session)}
<label>نام<input name="name" required maxlength="100"></label><label>دسته<select name="category">{options}</select></label><label>قیمت (تومان)<input name="price" required></label>
<label>موجودی<input name="stock" required></label><label>توضیح<textarea name="description"></textarea></label><label>رنگ تصویر جایگزین<input type="color" name="color" value="#7b3f6e"></label>
<label>عکس<input type="file" name="image" accept="image/jpeg,image/png,image/webp"></label><button class="btn">افزودن محصول</button></form></section>
<section class="panel"><h2>شمارش معکوس حراج</h2><form class="row" method="post" action="/admin/sale">{csrf(session)}<label>چند روز از حالا (۰ = خاموش)<input name="days" value="3"></label><button class="btn ghost">ثبت</button></form></section>
<section class="panel"><h2>نظرهای در انتظار</h2>{review_rows}</section></div>"""
    return layout(session, "مدیریت", body, noindex)
