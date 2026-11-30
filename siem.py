#!/usr/bin/env python3
"""
Mini-SIEM для SSH. Один файл, только стандартная библиотека.

Что умеет:
  * парсит auth.log (Debian/Ubuntu: /var/log/auth.log, RHEL: /var/log/secure)
  * правила: брутфорс, подбор по многим логинам, успешный вход после брутфорса, вход под root
  * привязка к MITRE ATT&CK
  * алерты в консоль и (по желанию) в Telegram
  * HTML-отчёт
  * режим слежения за логом в реальном времени (--follow)
  * демо-режим (--demo): сам генерирует лог с атаками

Примеры:
  python siem.py --demo
  python siem.py /var/log/auth.log
  python siem.py /var/log/auth.log --follow
  TG_TOKEN=123:ABC TG_CHAT=987654 python siem.py --demo
"""
import argparse
import html
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta

YEAR = datetime.now().year  # в syslog года нет, берём текущий

TS = r"^(\w{3}\s+\d+\s[\d:]+|\d{4}-\d\d-\d\dT[\d:]+)"
IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
PATTERNS = [
    ("fail", re.compile(TS + r".*Failed (?:password|publickey) for (?:invalid user )?(\S+) from " + IP)),
    ("success", re.compile(TS + r".*Accepted \w+ for (\S+) from " + IP)),
]

COLORS = {"CRITICAL": "\033[1;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m"}
RESET = "\033[0m"


# ---------------------------------------------------------------- парсер
def parse_line(line):
    for kind, rx in PATTERNS:
        m = rx.match(line)
        if m:
            stamp = " ".join(m[1].split())
            if "T" in stamp:  # ISO-формат: 2026-11-09T10:00:05+06:00
                t = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
            else:
                t = datetime.strptime(f"{YEAR} {stamp}", "%Y %b %d %H:%M:%S")
            return {"time": t, "type": kind, "user": m[2], "ip": m[3]}
    return None


def parse_file(path):
    events = []
    with open(path, errors="ignore") as f:
        for line in f:
            ev = parse_line(line)
            if ev:
                events.append(ev)
    return sorted(events, key=lambda e: e["time"])


# ---------------------------------------------------------------- детекция
class Detector:
    def __init__(self, limit=5, window=600, spray=3, lang="ru"):
        self.limit, self.window, self.spray, self.lang = limit, window, spray, lang
        self.fails = defaultdict(list)  # ip -> [(time, user)]
        self.last = {}  # (rule, ip) -> время последнего алерта (защита от спама)

    def _recent(self, ip, t):
        self.fails[ip] = [(x, u) for x, u in self.fails[ip] if (t - x).total_seconds() <= self.window]
        return self.fails[ip]

    def _alert(self, rule, level, mitre, ev, msg):
        key = (rule, ev["ip"])
        prev = self.last.get(key)
        if prev and (ev["time"] - prev).total_seconds() <= self.window:
            return []
        self.last[key] = ev["time"]
        return [{"time": ev["time"], "rule": rule, "level": level,
                 "mitre": mitre, "ip": ev["ip"], "msg": msg}]

    def process(self, ev):
        out, ip, t = [], ev["ip"], ev["time"]
        if ev["type"] == "fail":
            self.fails[ip].append((t, ev["user"]))
            recent = self._recent(ip, t)
            if len(recent) >= self.limit:
                out += self._alert("SSH-BRUTE-FORCE", "HIGH", "T1110", ev,
                                   tr(self.lang, "brute", n=len(recent), ip=ip, m=self.window // 60))
            users = {u for _, u in recent}
            if len(users) >= self.spray:
                out += self._alert("USER-SPRAYING", "HIGH", "T1110.003", ev,
                                   tr(self.lang, "spray", n=len(users), ip=ip, users=", ".join(sorted(users))))
        elif ev["type"] == "success":
            recent = self._recent(ip, t)
            if len(recent) >= self.limit:
                out += self._alert("SUCCESS-AFTER-BRUTE", "CRITICAL", "T1078", ev,
                                   tr(self.lang, "success", user=ev["user"], ip=ip, n=len(recent)))
            if ev["user"] == "root":
                out += self._alert("ROOT-LOGIN", "MEDIUM", "T1078", ev,
                                   tr(self.lang, "root", ip=ip))
        return out


# ---------------------------------------------------------------- вывод
def telegram(text):
    token, chat = os.getenv("TG_TOKEN"), os.getenv("TG_CHAT")
    if not (token and chat):
        return
    try:
        data = urllib.parse.urlencode({"chat_id": chat, "text": text}).encode()
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=5)
    except Exception as e:
        print(f"  (Telegram: ошибка отправки: {e})")


def emit(alert):
    c = COLORS.get(alert["level"], "")
    print(f"{c}[{alert['level']}]{RESET} {alert['time']:%H:%M:%S} {alert['rule']} ({alert['mitre']}): {alert['msg']}")
    telegram(f"[{alert['level']}] {alert['rule']} ({alert['mitre']})\n{alert['msg']}")


STR = {
    "ru": {
        "brute": "{n} неудачных входов с {ip} за {m} мин",
        "spray": "Перебор {n} разных логинов с {ip}: {users}",
        "success": "Успешный вход '{user}' с {ip} ПОСЛЕ {n} неудачных попыток. Вероятна компрометация!",
        "root": "Вход под root с {ip}",
        "title": "Mini-SIEM: отчёт по SSH",
        "no_events": "В файле не найдено событий входа по SSH.",
        "some_alerts": "Найдено алертов: {n}. Критичных нет.",
        "clean": "Угроз не найдено.",
        "period": "Период: {p}. Отчёт создан {t}.",
        "no_period": "событий нет",
        "s_events": "событий разобрано", "s_fails": "неудачных входов",
        "s_ips": "IP с неудачными входами", "s_alerts": "алертов",
        "h_timeline": "Хронология по IP", "h_alerts": "Алерты", "h_top": "Чаще всего ошибались в пароле",
        "CRITICAL": "Критично", "HIGH": "Высокий", "MEDIUM": "Средний",
        "l_fail": "неудачный вход", "l_ok": "успешный вход", "l_alert": "алерт (цвет = уровень)",
        "ok_tip": "Успешный вход", "aria": "Хронология событий по IP-адресам",
        "no_alerts": "Алертов нет.", "no_fails": "Неудачных входов нет.",
    },
    "kk": {
        "brute": "{ip} мекенжайынан {m} минут ішінде {n} сәтсіз кіру әрекеті",
        "spray": "{ip} мекенжайынан {n} түрлі логинді іріктеу: {users}",
        "success": "'{user}' пайдаланушысы {ip} мекенжайынан {n} сәтсіз әрекеттен КЕЙІН сәтті кірді. Бұзылу ықтимал!",
        "root": "{ip} мекенжайынан root атымен кіру",
        "title": "Mini-SIEM: SSH бойынша есеп",
        "no_events": "Файлда SSH арқылы кіру оқиғалары табылмады.",
        "some_alerts": "Табылған дабылдар: {n}. Сыни дабылдар жоқ.",
        "clean": "Қауіп табылмады.",
        "period": "Кезең: {p}. Есеп {t} уақытында жасалды.",
        "no_period": "оқиғалар жоқ",
        "s_events": "оқиға талданды", "s_fails": "сәтсіз кіру",
        "s_ips": "сәтсіз кіру жасаған IP", "s_alerts": "дабыл",
        "h_timeline": "IP бойынша хронология", "h_alerts": "Дабылдар", "h_top": "Құпиясөзді жиі қате енгізгендер",
        "CRITICAL": "Сыни", "HIGH": "Жоғары", "MEDIUM": "Орташа",
        "l_fail": "сәтсіз кіру", "l_ok": "сәтті кіру", "l_alert": "дабыл (түс = деңгей)",
        "ok_tip": "Сәтті кіру", "aria": "IP мекенжайлары бойынша оқиғалар хронологиясы",
        "no_alerts": "Дабылдар жоқ.", "no_fails": "Сәтсіз кіру жоқ.",
    },
    "en": {
        "brute": "{n} failed logins from {ip} in {m} min",
        "spray": "{n} different usernames tried from {ip}: {users}",
        "success": "Successful login '{user}' from {ip} AFTER {n} failed attempts. Likely compromise!",
        "root": "Root login from {ip}",
        "title": "Mini-SIEM: SSH report",
        "no_events": "No SSH login events found in the file.",
        "some_alerts": "Alerts found: {n}. No critical ones.",
        "clean": "No threats found.",
        "period": "Period: {p}. Report created {t}.",
        "no_period": "no events",
        "s_events": "events parsed", "s_fails": "failed logins",
        "s_ips": "IPs with failed logins", "s_alerts": "alerts",
        "h_timeline": "Timeline by IP", "h_alerts": "Alerts", "h_top": "Most failed password attempts",
        "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
        "l_fail": "failed login", "l_ok": "successful login", "l_alert": "alert (color = level)",
        "ok_tip": "Successful login", "aria": "Event timeline by IP address",
        "no_alerts": "No alerts.", "no_fails": "No failed logins.",
    },
}


def tr(lang, key, **kw):
    s = STR.get(lang, STR["ru"])[key]
    return s.format(**kw) if kw else s


LEVEL_CSS = {"CRITICAL": "var(--crit)", "HIGH": "var(--high)", "MEDIUM": "var(--med)"}
DARK = ("--bg:#10151b;--panel:#1a2029;--ink:#e6ebf2;--muted:#93a1b3;--line:#2c3644;"
        "--crit:#ff5c73;--high:#ff8a4c;--med:#e6b422;--ok:#4cc38a;--tick:#7d8a9b")

REPORT_CSS = """
:root{--bg:#f1f3f6;--panel:#fff;--ink:#16202c;--muted:#5d6b7c;--line:#d5dbe3;
--crit:#b3122b;--high:#c2410c;--med:#9a6700;--ok:#1f7a4d;--tick:#7a8696;
--font:Calibri,Carlito,"Segoe UI",system-ui,sans-serif}
:root[data-theme=dark]{%DARK%}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){%DARK%}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.5 var(--font);font-variant-numeric:tabular-nums}
main{max-width:1040px;margin:0 auto;padding:40px 20px 64px}
h1{font-size:clamp(1.7rem,3.4vw,2.4rem);line-height:1.15;font-weight:700;letter-spacing:-.01em;max-width:30em;margin:0 0 8px}
h2{font-size:1.2rem;font-weight:700;margin:44px 0 12px}
.sub{color:var(--muted);margin:0}
.stats{display:flex;flex-wrap:wrap;margin:28px 0 0;border-top:1px solid var(--line)}
.stat{flex:1 1 160px;padding:16px 20px 0 0}
.stat b{display:block;font-size:2.1rem;font-weight:700;line-height:1.1}
.stat span{color:var(--muted);font-size:.95rem}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 8px 12px}
.scroll{overflow-x:auto}.scroll svg{display:block;min-width:640px;width:100%;height:auto}
svg text{fill:var(--muted);font:12px var(--font)}
svg .lane{fill:var(--ink);font-size:13px}
.grid{stroke:var(--line);stroke-width:1;stroke-dasharray:2 4}
.rail{stroke:var(--line);stroke-width:1.5}
.tick{stroke:var(--tick);stroke-width:1.6}
.ok{fill:var(--ok)}
.legend{display:flex;flex-wrap:wrap;gap:6px 22px;margin:10px 12px 0;color:var(--muted);font-size:.92rem}
.legend i{display:inline-block;vertical-align:middle;margin-right:6px}
.alert{display:grid;grid-template-columns:76px 1fr;gap:2px 16px;padding:12px 0 12px 16px;border-top:1px solid var(--line);border-left:4px solid var(--c)}
.alert .t{color:var(--muted)}.alert .m{font-weight:700}.alert .d{grid-column:2;color:var(--muted)}
.lvl{color:var(--c)}
.bars{display:grid;grid-template-columns:max-content 1fr 3ch;gap:8px 14px;align-items:center}
.bar{height:12px;border-radius:3px;background:var(--high)}.bars .n{text-align:right}
@media print{body{background:#fff}}
""".replace("%DARK%", DARK)


def _timeline(events, alerts, lang):
    if not events:
        return ""
    t0 = min(e["time"] for e in events)
    t1 = max(e["time"] for e in events)
    span = max((t1 - t0).total_seconds(), 1)
    X0, W, LANE = 140, 740, 40
    ips = list(dict.fromkeys(e["ip"] for e in sorted(events, key=lambda e: e["time"])))
    h = 30 + LANE * len(ips)

    def x(t):
        return X0 + (t - t0).total_seconds() / span * W

    out = [f'<svg viewBox="0 0 {X0 + W + 20} {h}" role="img" aria-label="{tr(lang, "aria")}">']
    for i in range(5):
        gx = X0 + W * i / 4
        label = (t0 + (t1 - t0) * i / 4).strftime("%H:%M")
        out.append(f'<line x1="{gx:.1f}" y1="16" x2="{gx:.1f}" y2="{h}" class="grid"/>'
                   f'<text x="{gx:.1f}" y="11" text-anchor="middle">{label}</text>')
    for n, ip in enumerate(ips):
        y = 30 + n * LANE + LANE / 2
        out.append(f'<text x="{X0 - 12}" y="{y + 4}" class="lane" text-anchor="end">{html.escape(ip)}</text>'
                   f'<line x1="{X0}" y1="{y}" x2="{X0 + W}" y2="{y}" class="rail"/>')
        for ev in events:
            if ev["ip"] != ip:
                continue
            ex = x(ev["time"])
            if ev["type"] == "fail":
                out.append(f'<line x1="{ex:.1f}" y1="{y - 7}" x2="{ex:.1f}" y2="{y + 7}" class="tick"/>')
            else:
                out.append(f'<circle cx="{ex:.1f}" cy="{y}" r="5" class="ok">'
                           f'<title>{tr(lang, "ok_tip")}: {html.escape(ev["user"])}</title></circle>')
        for a in alerts:
            if a["ip"] == ip:
                ax = x(a["time"])
                col = LEVEL_CSS.get(a["level"], "var(--tick)")
                out.append(f'<path d="M{ax - 6:.1f} {y - 18} h12 l-6 9z" fill="{col}">'
                           f'<title>{html.escape(a["rule"])} {a["time"]:%H:%M:%S}</title></path>')
    out.append("</svg>")
    legend = ('<div class="legend">'
              f'<span><i style="width:2px;height:12px;background:var(--tick)"></i>{tr(lang, "l_fail")}</span>'
              f'<span><i style="width:10px;height:10px;border-radius:50%;background:var(--ok)"></i>{tr(lang, "l_ok")}</span>'
              '<span><i style="border:6px solid transparent;border-top:9px solid var(--high);border-bottom:0"></i>'
              f'{tr(lang, "l_alert")}</span></div>')
    return f'<div class="panel"><div class="scroll">{"".join(out)}</div>{legend}</div>'


def build_report(events, alerts, lang="ru"):
    e = html.escape
    fails = Counter(ev["ip"] for ev in events if ev["type"] == "fail")
    top = fails.most_common(10)
    peak = top[0][1] if top else 1
    crit = [a for a in alerts if a["level"] == "CRITICAL"]
    if not events:
        headline = tr(lang, "no_events")
    elif crit:
        headline = e(crit[0]["msg"])
    elif alerts:
        headline = tr(lang, "some_alerts", n=len(alerts))
    else:
        headline = tr(lang, "clean")
    if events:
        period = f"{min(x['time'] for x in events):%d.%m.%Y %H:%M} – {max(x['time'] for x in events):%H:%M}"
    else:
        period = tr(lang, "no_period")

    alert_rows = "".join(
        f"<div class='alert' style='--c:{LEVEL_CSS.get(a['level'], 'var(--tick)')}'>"
        f"<span class='t'>{a['time']:%H:%M:%S}</span>"
        f"<span class='m'><span class='lvl'>{tr(lang, a['level'])}</span> · {e(a['rule'])}</span>"
        f"<span class='d'>{e(a['msg'])} (MITRE {e(a['mitre'])})</span></div>"
        for a in alerts) or f"<p class='sub'>{tr(lang, 'no_alerts')}</p>"

    bars = "".join(
        f"<span>{e(ip)}</span><div><div class='bar' style='width:{max(3, n * 100 // peak)}%'></div></div>"
        f"<span class='n'>{n}</span>" for ip, n in top) or f"<p class='sub'>{tr(lang, 'no_fails')}</p>"

    return (
        f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{tr(lang, 'title')}</title><style>{REPORT_CSS}</style></head><body><main>"
        f"<h1>{headline}</h1>"
        f"<p class='sub'>{tr(lang, 'period', p=period, t=f'{datetime.now():%d.%m.%Y %H:%M}')}</p>"
        "<div class='stats'>"
        f"<div class='stat'><b>{len(events)}</b><span>{tr(lang, 's_events')}</span></div>"
        f"<div class='stat'><b>{sum(fails.values())}</b><span>{tr(lang, 's_fails')}</span></div>"
        f"<div class='stat'><b>{len(fails)}</b><span>{tr(lang, 's_ips')}</span></div>"
        f"<div class='stat'><b>{len(alerts)}</b><span>{tr(lang, 's_alerts')}</span></div></div>"
        f"<h2>{tr(lang, 'h_timeline')}</h2>{_timeline(events, alerts, lang)}"
        f"<h2>{tr(lang, 'h_alerts')}</h2>{alert_rows}"
        f"<h2>{tr(lang, 'h_top')}</h2><div class='bars'>{bars}</div>"
        "</main></body></html>"
    )


def write_report(path, events, alerts, lang="ru"):
    with open(path, "w", encoding="utf-8") as f:
        f.write(build_report(events, alerts, lang))


# ---------------------------------------------------------------- демо
def generate_demo(path):
    base = datetime.now().replace(hour=10, minute=0, second=0, microsecond=0)
    lines = []

    def add(sec, text):
        t = base + timedelta(seconds=sec)
        lines.append(f"{t:%b} {t.day:2d} {t:%H:%M:%S} srv sshd[{1000 + len(lines)}]: {text}")

    # нормальная активность
    add(5, "Accepted publickey for alice from 192.168.1.10 port 51000 ssh2")
    add(40, "Failed password for alice from 192.168.1.10 port 51010 ssh2")
    add(45, "Accepted password for alice from 192.168.1.10 port 51011 ssh2")
    add(300, "Accepted publickey for bob from 192.168.1.11 port 52000 ssh2")
    # медленный сканер: порог не достигается, алерта быть не должно
    add(100, "Failed password for invalid user guest from 198.51.100.23 port 4000 ssh2")
    add(900, "Failed password for invalid user guest from 198.51.100.23 port 4001 ssh2")
    # основная атака: брутфорс с подбором логинов и успешный вход
    users = ["root", "admin", "test", "oracle", "ubuntu", "root", "admin", "pi"]
    for i, u in enumerate(users):
        pre = "invalid user " if u not in ("root", "ubuntu") else ""
        add(1200 + i * 2, f"Failed password for {pre}{u} from 203.0.113.7 port {40000 + i} ssh2")
    add(1220, "Accepted password for ubuntu from 203.0.113.7 port 40100 ssh2")
    # вход под root с постороннего адреса
    add(1500, "Accepted password for root from 203.0.113.50 port 41000 ssh2")
    # второй брутфорсер, без успеха
    for i in range(7):
        add(1800 + i, f"Failed password for invalid user admin from 192.0.2.99 port {42000 + i} ssh2")

    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Демо-лог создан: {path} ({len(lines)} строк)\n")


# ---------------------------------------------------------------- режимы
def run_batch(path, det, report):
    events = parse_file(path)
    alerts = []
    for ev in events:
        for a in det.process(ev):
            emit(a)
            alerts.append(a)
    write_report(report, events, alerts)
    fails = sum(1 for e in events if e["type"] == "fail")
    print(f"\nСобытий: {len(events)}, неудачных входов: {fails}, алертов: {len(alerts)}")
    print(f"HTML-отчёт: {os.path.abspath(report)}")


def run_follow(path, det, report):
    print(f"Слежу за {path} (Ctrl+C для выхода)...")
    events, alerts = [], []
    try:
        with open(path, errors="ignore") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                ev = parse_line(line)
                if ev:
                    events.append(ev)
                    for a in det.process(ev):
                        emit(a)
                        alerts.append(a)
    except KeyboardInterrupt:
        write_report(report, events, alerts)
        print(f"\nОтчёт сохранён: {os.path.abspath(report)}")


def main():
    ap = argparse.ArgumentParser(description="Mini-SIEM для SSH-логов")
    ap.add_argument("logfile", nargs="?", help="путь к auth.log")
    ap.add_argument("--demo", action="store_true", help="сгенерировать демо-лог и проанализировать его")
    ap.add_argument("--follow", action="store_true", help="следить за логом в реальном времени")
    ap.add_argument("--report", default="report.html", help="путь для HTML-отчёта")
    ap.add_argument("--limit", type=int, default=5, help="порог неудачных входов (по умолчанию 5)")
    ap.add_argument("--window", type=int, default=600, help="окно в секундах (по умолчанию 600)")
    args = ap.parse_args()

    path = args.logfile
    if args.demo:
        path = "demo_auth.log"
        generate_demo(path)
    if not path:
        ap.error("укажите путь к логу или используйте --demo")
    if not os.path.exists(path):
        sys.exit(f"Файл не найден: {path}")

    det = Detector(limit=args.limit, window=args.window)
    (run_follow if args.follow else run_batch)(path, det, args.report)


if __name__ == "__main__":
    main()
