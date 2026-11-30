"""Локальный помощник Mini-SIEM (ru / kk / en).
Работает без интернета и без внешних моделей: подбирает ответ по ключевым словам
и объясняет последний отчёт пользователя по встроенным правилам."""
import re
from collections import Counter

# (тема, ключевые слова). Чем длиннее найденное слово, тем больше вес темы;
# при равенстве выигрывает более ранняя тема. Слова ищутся с начала слова (основы).
TOPICS = [
    ("success", ["success-after", "успешн", "компромет", "взлом", "сәтті кір", "бұзыл", "compromis", "breach", "hacked"]),
    ("spray", ["spray", "спрей", "разных логин", "перебор логин", "логиндерді", "түрлі логин", "usernames"]),
    ("brute", ["brute", "брутфорс", "перебор", "подбор", "іріктеу", "guess"]),
    ("root", ["root", "рут"]),
    ("fail2ban", ["fail2ban", "блокиров", "заблокир", "бұғат", "block"]),
    ("keys", ["ключ", "ssh-keygen", "ed25519", "кілт", "key"]),
    ("twofa", ["2fa", "двухфактор", "two-factor", "two factor", "mfa", "екі фактор", "аутентификатор", "authenticator", "totp"]),
    ("thresholds", ["порог", "лимит", "окно", "окна", "threshold", "limit", "window", "шек", "терезе"]),
    ("harden", ["защит", "безопас", "укреп", "harden", "secure", "protect", "қорға", "қауіпсіз", "что делать",
                "what to do", "what should i do", "не істеу"]),
    ("privacy", ["приват", "конфиденц", "куда отправ", "privacy", "private", "құпиялылық", "интернет", "internet", "offline", "офлайн"]),
    ("logs", ["auth.log", "/var/log", "лог-файл", "лог файл", "log file", "логты қайдан", "где найти лог", "формат"]),
    ("explain", ["отчет", "результат", "мой анализ", "что нашел", "итог", "сводк", "report", "result",
                 "what did you find", "my scan", "summary", "есеп", "есеб", "нәтиже", "не таптың", "қорытынды"]),
    ("hello", ["привет", "здравств", "сәлем", "салем", "hello"]),
]

RULE_ORDER = ["SUCCESS-AFTER-BRUTE", "SSH-BRUTE-FORCE", "USER-SPRAYING", "ROOT-LOGIN"]

TEXT = {
    "ru": {
        "brute": "Брутфорс — это подбор пароля перебором: злоумышленник много раз пробует войти. Правило SSH-BRUTE-FORCE срабатывает, когда с одного IP набирается столько неудачных входов за выбранное окно, сколько указано в пороге. Что делать: заблокируйте IP (например, через fail2ban), отключите вход по паролю и используйте SSH-ключи.",
        "spray": "Перебор логинов (USER-SPRAYING): с одного IP пробуют сразу несколько разных имён пользователей, например admin, test, ubuntu. Так ищут слабые или забытые учётные записи. Удалите ненужные аккаунты, отключите вход по паролю и заблокируйте источник.",
        "success": "SUCCESS-AFTER-BRUTE — самый опасный сигнал: после серии неудачных попыток с того же IP вход удался. Вероятно, пароль подобран. Действуйте сразу: завершите чужие сессии (who, pkill -u имя), смените пароль и ключи этого пользователя, проверьте cron, authorized_keys и новые аккаунты, затем заблокируйте IP.",
        "root": "ROOT-LOGIN: выполнен вход под root. Прямой вход root по SSH лучше запретить: в /etc/ssh/sshd_config укажите PermitRootLogin no, работайте под обычным пользователем и повышайте права через sudo. Если вход был не ваш, действуйте как при компрометации.",
        "harden": "Базовая защита SSH: 1) вход только по ключам (PasswordAuthentication no); 2) запрет входа root (PermitRootLogin no); 3) fail2ban для автоматической блокировки; 4) 2FA для важных аккаунтов; 5) доступ только с нужных IP или через VPN; 6) регулярные обновления. После правки sshd_config перезапустите службу sshd.",
        "fail2ban": "fail2ban читает auth.log и сам блокирует IP после нескольких неудачных входов. На Debian/Ubuntu: sudo apt install fail2ban, затем включите защиту sshd в /etc/fail2ban/jail.local. Порог и время блокировки подберите под себя.",
        "keys": "Вход по ключам надёжнее паролей: ключ нельзя подобрать перебором. Создайте пару командой ssh-keygen -t ed25519, добавьте открытый ключ на сервер (ssh-copy-id), проверьте вход и только потом поставьте PasswordAuthentication no.",
        "twofa": "Двухфакторная защита добавляет к паролю одноразовый код из приложения. Включите её в разделе «Аккаунт»: добавьте ключ в Google Authenticator, Aegis или 2FAS и подтвердите кодом. Тогда украденного пароля недостаточно для входа в Mini-SIEM.",
        "thresholds": "Порог — это число неудачных входов с одного IP за окно времени. Меньше порог — больше алертов и ложных срабатываний; больше порог — меньше шума, но можно пропустить медленный перебор. Для начала подойдёт 5 входов за 10 минут. Меняйте значения в разделе «Анализ логов».",
        "privacy": "Файл лога обрабатывается на вашем компьютере и никуда не отправляется. Помощник тоже работает локально, без интернета: он использует встроенные правила и ваш последний отчёт. Пароли хранятся только в виде хеша.",
        "logs": "Нужен файл auth.log (Debian/Ubuntu, обычно /var/log/auth.log) или secure (RHEL/CentOS, /var/log/secure). Скопируйте его на этот компьютер и выберите в разделе «Анализ логов». Для проверки можно запустить демо.",
        "hello": "Здравствуйте! Я помощник Mini-SIEM. Могу объяснить ваш отчёт и алерты и подсказать, как защитить SSH-сервер. Спросите, например: «Объясни мой отчёт».",
        "fallback": "Я пока не понял вопрос. Могу рассказать про: брутфорс, перебор логинов, успешный вход после перебора, вход под root, защиту SSH, fail2ban, SSH-ключи, 2FA, пороги, формат логов. Или попросите: «Объясни мой отчёт».",
        "no_data": "Пока нет данных: запустите демо или загрузите лог в разделе «Анализ логов», и я объясню результат.",
        "head": "Разобрано событий: {events}, неудачных входов: {fails}, алертов: {alerts}.",
        "server": " Сервер: {server}.",
        "clean": "Угроз не найдено. Продолжайте следить за логами.",
        "found": "Что найдено:",
        "src": "Источники (IP): {ips}.",
        "first": "Начните с SUCCESS-AFTER-BRUTE: это возможный взлом.",
        "rule": {
            "SSH-BRUTE-FORCE": "много неудачных входов с одного IP, это подбор пароля. Заблокируйте IP и включите вход по ключам.",
            "USER-SPRAYING": "перебор разных логинов с одного IP. Удалите лишние аккаунты и заблокируйте источник.",
            "SUCCESS-AFTER-BRUTE": "вход удался после серии неудач, возможна компрометация. Срочно смените пароль и проверьте сессии.",
            "ROOT-LOGIN": "вход под root. Запретите его (PermitRootLogin no) и используйте sudo.",
        },
    },
    "kk": {
        "brute": "Брутфорс — құпиясөзді іріктеп табу: шабуылдаушы көп рет кіруге тырысады. SSH-BRUTE-FORCE ережесі бір IP-ден таңдалған уақыт терезесінде сәтсіз кіру саны шекке жеткенде іске қосылады. Не істеу керек: IP-ді бұғаттаңыз (мысалы, fail2ban арқылы), құпиясөзбен кіруді өшіріп, SSH кілттерін пайдаланыңыз.",
        "spray": "Логиндерді іріктеу (USER-SPRAYING): бір IP-ден бірден бірнеше түрлі пайдаланушы атын (admin, test, ubuntu) байқап көреді. Осылай әлсіз немесе ұмытылған аккаунттарды іздейді. Қажетсіз аккаунттарды жойыңыз, құпиясөзбен кіруді өшіріңіз, көзін бұғаттаңыз.",
        "success": "SUCCESS-AFTER-BRUTE — ең қауіпті белгі: сол IP-ден бірнеше сәтсіз әрекеттен кейін кіру сәтті болды. Құпиясөз табылған болуы мүмкін. Дереу әрекет етіңіз: бөтен сеанстарды тоқтатыңыз (who, pkill -u аты), пайдаланушының құпиясөзі мен кілттерін ауыстырыңыз, cron, authorized_keys және жаңа аккаунттарды тексеріңіз, содан кейін IP-ді бұғаттаңыз.",
        "root": "ROOT-LOGIN: root атымен кіру болды. SSH арқылы root кіруіне тыйым салған жөн: /etc/ssh/sshd_config файлында PermitRootLogin no деп көрсетіңіз, қарапайым пайдаланушымен жұмыс істеп, құқықты sudo арқылы көтеріңіз. Егер кіру сіздікі болмаса, бұзылу кезіндегідей әрекет етіңіз.",
        "harden": "SSH-тың негізгі қорғанысы: 1) тек кілтпен кіру (PasswordAuthentication no); 2) root кіруіне тыйым (PermitRootLogin no); 3) автоматты бұғаттау үшін fail2ban; 4) маңызды аккаунттарға 2FA; 5) қолжетімділікті керекті IP немесе VPN арқылы шектеу; 6) жүйені жаңартып тұру. sshd_config өзгерткен соң sshd қызметін қайта іске қосыңыз.",
        "fail2ban": "fail2ban auth.log файлын оқып, бірнеше сәтсіз кіруден кейін IP-ді өзі бұғаттайды. Debian/Ubuntu жүйесінде: sudo apt install fail2ban, содан кейін /etc/fail2ban/jail.local файлында sshd қорғанысын қосыңыз. Шек пен бұғаттау уақытын өзіңізге қарай таңдаңыз.",
        "keys": "Кілтпен кіру құпиясөзден сенімдірек: кілтті іріктеп табу мүмкін емес. ssh-keygen -t ed25519 пәрменімен кілт жұбын жасаңыз, ашық кілтті серверге қосыңыз (ssh-copy-id), кіруді тексеріңіз де, содан кейін ғана PasswordAuthentication no қойыңыз.",
        "twofa": "Екі факторлы қорғаныс құпиясөзге қосымша қолданбадағы бір реттік кодты талап етеді. Оны «Аккаунт» бөлімінде қосыңыз: кілтті Google Authenticator, Aegis немесе 2FAS қолданбасына енгізіп, кодпен растаңыз. Сонда ұрланған құпиясөз Mini-SIEM-ге кіру үшін жеткіліксіз болады.",
        "thresholds": "Шек — бір IP-ден уақыт терезесі ішіндегі сәтсіз кіру саны. Шек аз болса, дабыл көп әрі жалған іске қосылулар да көп; шек көп болса, шу аз, бірақ баяу іріктеуді қалдырып кетуіңіз мүмкін. Бастау үшін 10 минутта 5 кіру жарайды. Мәндерді «Логты талдау» бөлімінде өзгертіңіз.",
        "privacy": "Лог файлы сіздің компьютеріңізде өңделеді және еш жаққа жіберілмейді. Көмекші де интернетсіз, жергілікті жұмыс істейді: ол кіріктірілген ережелер мен соңғы есебіңізді пайдаланады. Құпиясөздер тек хеш түрінде сақталады.",
        "logs": "auth.log (Debian/Ubuntu, әдетте /var/log/auth.log) немесе secure (RHEL/CentOS, /var/log/secure) файлы керек. Оны осы компьютерге көшіріп, «Логты талдау» бөлімінде таңдаңыз. Тексеру үшін демоны іске қосуға болады.",
        "hello": "Сәлем! Мен Mini-SIEM көмекшісімін. Есебіңізді, дабылдарды түсіндіріп, SSH серверін қалай қорғау керектігін айта аламын. Мысалы: «Менің есебімді түсіндір».",
        "fallback": "Сұрағыңызды түсінбедім. Мына тақырыптар бойынша айта аламын: брутфорс, логиндерді іріктеу, іріктеуден кейінгі сәтті кіру, root кіруі, SSH қорғанысы, fail2ban, SSH кілттері, 2FA, шектер, лог форматы. Немесе «Менің есебімді түсіндір» деп сұраңыз.",
        "no_data": "Әзірге дерек жоқ: «Логты талдау» бөлімінде демоны іске қосыңыз немесе лог жүктеңіз, мен нәтижені түсіндіремін.",
        "head": "Талданған оқиғалар: {events}, сәтсіз кіру: {fails}, дабылдар: {alerts}.",
        "server": " Сервер: {server}.",
        "clean": "Қауіп табылмады. Логтарды бақылап отырыңыз.",
        "found": "Табылғаны:",
        "src": "Көздері (IP): {ips}.",
        "first": "SUCCESS-AFTER-BRUTE-тан бастаңыз: бұл мүмкін бұзылу.",
        "rule": {
            "SSH-BRUTE-FORCE": "бір IP-ден көп сәтсіз кіру, бұл құпиясөзді іріктеу. IP-ді бұғаттап, кілтпен кіруді қосыңыз.",
            "USER-SPRAYING": "бір IP-ден түрлі логиндерді іріктеу. Артық аккаунттарды жойып, көзін бұғаттаңыз.",
            "SUCCESS-AFTER-BRUTE": "сәтсіз әрекеттер сериясынан кейін кіру сәтті болды, бұзылу мүмкін. Құпиясөзді тез ауыстырып, сеанстарды тексеріңіз.",
            "ROOT-LOGIN": "root атымен кіру. Оған тыйым салыңыз (PermitRootLogin no) және sudo қолданыңыз.",
        },
    },
    "en": {
        "brute": "Brute force means guessing a password by trying many times. The SSH-BRUTE-FORCE rule fires when one IP reaches your failed-login threshold within the time window. What to do: block the IP (for example with fail2ban), turn off password login and use SSH keys.",
        "spray": "Username spraying (USER-SPRAYING): one IP tries several different usernames such as admin, test or ubuntu, looking for weak or forgotten accounts. Remove unused accounts, turn off password login and block the source.",
        "success": "SUCCESS-AFTER-BRUTE is the most dangerous signal: a login succeeded from the same IP after a series of failures, so the password was probably guessed. Act at once: end foreign sessions (who, pkill -u name), change that user's password and keys, check cron, authorized_keys and new accounts, then block the IP.",
        "root": "ROOT-LOGIN: someone logged in as root. It is better to forbid direct root login over SSH: set PermitRootLogin no in /etc/ssh/sshd_config, work as a normal user and use sudo. If the login was not yours, treat it as a compromise.",
        "harden": "Basic SSH hardening: 1) keys only (PasswordAuthentication no); 2) no root login (PermitRootLogin no); 3) fail2ban for automatic blocking; 4) 2FA for important accounts; 5) allow only the IPs you need, or use a VPN; 6) keep the system updated. Restart sshd after editing sshd_config.",
        "fail2ban": "fail2ban reads auth.log and blocks an IP by itself after several failed logins. On Debian/Ubuntu: sudo apt install fail2ban, then enable the sshd jail in /etc/fail2ban/jail.local. Tune the threshold and ban time to your needs.",
        "keys": "Key login is stronger than passwords: a key cannot be guessed by brute force. Create a pair with ssh-keygen -t ed25519, copy the public key to the server (ssh-copy-id), check that you can log in, and only then set PasswordAuthentication no.",
        "twofa": "Two-factor authentication adds a one-time code from an app on top of your password. Turn it on in the Account section: add the key to Google Authenticator, Aegis or 2FAS and confirm with a code. Then a stolen password is not enough to get into Mini-SIEM.",
        "thresholds": "The threshold is the number of failed logins from one IP within a time window. A lower threshold gives more alerts and more false positives; a higher one is quieter but can miss a slow brute force. 5 failures in 10 minutes is a good start. Change the values in the Log analysis section.",
        "privacy": "The log file is processed on your computer and is never sent anywhere. The assistant also runs locally with no internet: it uses built-in rules and your latest report. Passwords are stored only as hashes.",
        "logs": "You need auth.log (Debian/Ubuntu, usually /var/log/auth.log) or secure (RHEL/CentOS, /var/log/secure). Copy it to this computer and choose it in the Log analysis section. You can also run the demo to try things out.",
        "hello": "Hello! I'm the Mini-SIEM assistant. I can explain your report and alerts and suggest how to secure an SSH server. Try asking: \"Explain my report\".",
        "fallback": "I did not understand that yet. I can talk about: brute force, username spraying, a successful login after brute force, root login, SSH hardening, fail2ban, SSH keys, 2FA, thresholds, log formats. Or ask: \"Explain my report\".",
        "no_data": "No data yet: run the demo or upload a log in the Log analysis section and I will explain the result.",
        "head": "Events parsed: {events}, failed logins: {fails}, alerts: {alerts}.",
        "server": " Server: {server}.",
        "clean": "No threats found. Keep watching your logs.",
        "found": "What was found:",
        "src": "Sources (IP): {ips}.",
        "first": "Start with SUCCESS-AFTER-BRUTE: it may be a real compromise.",
        "rule": {
            "SSH-BRUTE-FORCE": "many failed logins from one IP, which is password guessing. Block the IP and switch to key login.",
            "USER-SPRAYING": "different usernames tried from one IP. Remove spare accounts and block the source.",
            "SUCCESS-AFTER-BRUTE": "a login succeeded after a series of failures, so it may be compromised. Change the password now and check sessions.",
            "ROOT-LOGIN": "login as root. Forbid it (PermitRootLogin no) and use sudo.",
        },
    },
}


def _norm(s):
    return s.lower().replace("ё", "е")


def _score(text, words):
    return sum(len(w) for w in words if re.search(r"(?<!\w)" + re.escape(w), text))


def explain(lang, last):
    L = TEXT[lang]
    if not last:
        return L["no_data"]
    head = L["head"].format(events=last["events"], fails=last["fails"], alerts=last["alerts"])
    if last.get("server"):
        head += L["server"].format(server=last["server"])
    items = last.get("items", [])
    if not items:
        return f"{head}\n{L['clean']}"
    counts = Counter(i["rule"] for i in items)
    lines = [head, L["found"]]
    for rule in RULE_ORDER:
        if rule in counts:
            lines.append(f"• {rule} ({counts[rule]}): {L['rule'][rule]}")
    ips = [ip for ip, _ in Counter(i["ip"] for i in items).most_common(5)]
    lines.append(L["src"].format(ips=", ".join(ips)))
    if "SUCCESS-AFTER-BRUTE" in counts:
        lines.append(L["first"])
    return "\n".join(lines)


def reply(message, lang="ru", last=None):
    lang = lang if lang in TEXT else "ru"
    text = _norm(message or "")
    best, best_score = None, 0
    for topic, words in TOPICS:
        sc = _score(text, [_norm(w) for w in words])
        if sc > best_score:
            best, best_score = topic, sc
    if best is None:
        return TEXT[lang]["fallback"]
    if best == "explain":
        return explain(lang, last)
    return TEXT[lang][best]
