"""AttendSecure - AI-Powered Student Attendance & Security System (web version).
Roles: admin, teacher, student.  Rotating QR check-in + session-wise reports."""
import csv, hmac, io, os, re, socket, sqlite3, statistics, time
from datetime import datetime
from functools import wraps
from hashlib import pbkdf2_hmac

import qrcode
from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, send_file, session, url_for)
from logic import attend_gate                      # DEF gate

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "attendance.db")
MAX_FAILS, LOCK_SECONDS = 3, 300
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
URL_RE = re.compile(r"^https?://[\w.\-]+(:\d+)?$")
DEFAULTS = {"late_limit": "15", "dup_window": "5", "z": "2.0", "lock": "0", "rotate": "15", "base_url": ""}
FAILS = {}

app = Flask(__name__)
keyfile = os.path.join(BASE, "secret.key")
if not os.path.exists(keyfile):
    with open(keyfile, "wb") as f:
        f.write(os.urandom(32))
with open(keyfile, "rb") as f:
    app.secret_key = f.read()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("HTTPS", "") == "1")


# ------------------------------------------------------------ database
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def hash_pin(pin, salt=None):
    salt = salt or os.urandom(16)
    return salt.hex(), pbkdf2_hmac("sha256", pin.encode(), salt, 100_000).hex()


def check_pin(pin, salt_hex, hash_hex):
    return hmac.compare_digest(hash_pin(pin, bytes.fromhex(salt_hex))[1], hash_hex)


def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS admins(username TEXT PRIMARY KEY, salt TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS teachers(teacher_id TEXT PRIMARY KEY, name TEXT, salt TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS subjects(code TEXT PRIMARY KEY, name TEXT, teacher_id TEXT);
    CREATE TABLE IF NOT EXISTS students(student_id TEXT PRIMARY KEY, name TEXT, branch TEXT, salt TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY AUTOINCREMENT, subject TEXT, teacher_id TEXT,
        date TEXT, start_time TEXT, end_time TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS attendance(id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER,
        student_id TEXT, name TEXT, date TEXT, time TEXT, status TEXT, reason TEXT, review TEXT DEFAULT 'pending');
    CREATE TABLE IF NOT EXISTS security_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, event TEXT,
        detail TEXT, username TEXT);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    """)
    if not con.execute("SELECT 1 FROM admins").fetchone():
        s, h = hash_pin("1234")
        con.execute("INSERT INTO admins VALUES('admin',?,?)", (s, h))
    if not con.execute("SELECT 1 FROM teachers").fetchone():
        for tid, name in (("T01", "Prof. Rao"), ("T02", "Prof. Iyer")):
            s, h = hash_pin("0000")
            con.execute("INSERT INTO teachers VALUES(?,?,?,?)", (tid, name, s, h))
        con.executemany("INSERT INTO subjects VALUES(?,?,?)", [
            ("CPA", "Computer Programming & Applications", "T01"), ("IIC", "Intro to Information & Cyber security", "T01"),
            ("DEF", "Digital Electronics Fundamentals", "T02")])
    if not con.execute("SELECT 1 FROM students").fetchone():
        seed = [("S001", "Ishita", "CSIT"), ("S002", "Gargi", "CSIT"), ("S003", "Harshita", "CSIT"),
                ("S004", "Madhuri", "CSIT"), ("S005", "Arya", "CSIT")]
        path = os.path.join(BASE, "students.csv")
        if os.path.exists(path):
            with open(path, newline="", encoding="utf-8-sig") as f:
                seed = [(r["student_id"].strip().upper(), r["name"].strip(), r.get("branch", "").strip())
                        for r in csv.DictReader(f)]
        for sid, name, branch in seed:
            s, h = hash_pin("0000")
            con.execute("INSERT OR IGNORE INTO students VALUES(?,?,?,?,?)", (sid, name, branch, s, h))
    con.commit()
    con.close()


def get_settings():
    s = dict(DEFAULTS)
    s.update({r["key"]: r["value"] for r in db().execute("SELECT * FROM settings")})
    return s


def log_event(event, detail="", user=""):
    db().execute("INSERT INTO security_log(ts,event,detail,username) VALUES(?,?,?,?)",
                 (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), event, detail, user))
    db().commit()


# ------------------------------------------------------------ auth
HOME = {"admin": "dashboard", "teacher": "sessions", "student": "me"}


def login_required(*roles):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **k):
            if "role" not in session:
                return redirect(url_for("login"))
            if roles and session["role"] not in roles:
                flash("You do not have access to that page.", "err")
                return redirect(url_for(HOME[session["role"]]))
            return f(*a, **k)
        return wrapper
    return deco


@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        role = request.form.get("role")
        role = role if role in ("admin", "teacher", "student") else "admin"
        user = request.form.get("username", "").strip()
        user = user.lower() if role == "admin" else user.upper()
        pin = request.form.get("pin", "")
        key = f"{role}:{user}"
        st = FAILS.setdefault(key, {"n": 0, "until": 0})
        if time.time() < st["until"]:
            flash(f"Too many failed attempts. Try again in {int(st['until'] - time.time())} seconds.", "err")
            return render_template("login.html")
        table, col = {"admin": ("admins", "username"), "teacher": ("teachers", "teacher_id"),
                      "student": ("students", "student_id")}[role]
        row = db().execute(f"SELECT salt,hash FROM {table} WHERE {col}=?", (user,)).fetchone()
        if row and check_pin(pin, row["salt"], row["hash"]):
            FAILS.pop(key, None)
            session.clear()
            session.update(role=role, user=user)
            log_event("LOGIN_OK", f"{role} login", user)
            nxt = request.form.get("next", "")
            if role == "student" and nxt.startswith("/checkin/"):
                return redirect(nxt)
            return redirect(url_for(HOME[role]))
        st["n"] += 1
        log_event("LOGIN_FAILED", f"{role} '{user[:30]}' attempt {st['n']}/{MAX_FAILS}", user[:30])
        if st["n"] >= MAX_FAILS:
            st.update(n=0, until=time.time() + LOCK_SECONDS)
            log_event("LOCKOUT", f"{role} '{user[:30]}' locked for {LOCK_SECONDS // 60} min", user[:30])
            flash(f"Account locked for {LOCK_SECONDS // 60} minutes after {MAX_FAILS} failed attempts.", "err")
        else:
            flash(f"Wrong ID or PIN. {MAX_FAILS - st['n']} attempt(s) left.", "err")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------ helpers
def tmin(t):
    h, m, s = map(int, t.split(":"))
    return h * 60 + m + s / 60


def my_subjects():
    if session["role"] == "admin":
        return db().execute("SELECT * FROM subjects ORDER BY code").fetchall()
    return db().execute("SELECT * FROM subjects WHERE teacher_id=? ORDER BY code", (session["user"],)).fetchall()


def codes_and_marks():
    codes = [r["code"] for r in my_subjects()]
    return codes, ",".join("?" * len(codes))


def get_ses(sid):
    """Session the logged-in admin/teacher is allowed to touch, else None."""
    if session.get("role") not in ("admin", "teacher"):
        return None
    ses = db().execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if ses and ses["subject"] in [r["code"] for r in my_subjects()]:
        return ses
    return None


def lateness_stats():
    """AM-I: mean / SD of minutes-after-class-start for all Present entries."""
    rows = db().execute("SELECT a.time t, s.start_time st FROM attendance a JOIN sessions s ON s.id=a.session_id "
                        "WHERE a.status='Present'").fetchall()
    xs = [tmin(r["t"]) - tmin(r["st"]) for r in rows]
    if len(xs) < 5:
        return None, None, xs
    return statistics.mean(xs), max(statistics.stdev(xs), 3.0), xs


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def base_url():
    return get_settings()["base_url"] or f"http://{lan_ip()}:5000"


# ---- rotating QR: token = HMAC(secret, session:time-window); changes every `rotate` seconds
def rotate_secs():
    return max(5, int(float(get_settings()["rotate"])))


def cur_win():
    return int(time.time() // rotate_secs())


def make_token(sid, win):
    return hmac.new(app.secret_key, f"{sid}:{win}".encode(), "sha256").hexdigest()[:12]


def token_ok(sid, tok):
    w = cur_win()                                   # current or previous window (grace for slow scans)
    return any(hmac.compare_digest(make_token(sid, x), tok) for x in (w, w - 1))


# ------------------------------------------------------------ core attendance logic
def process_scan(sid, ses):
    s, now = get_settings(), datetime.now()
    date, tstr = now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S")
    stu = db().execute("SELECT * FROM students WHERE student_id=?", (sid,)).fetchone()
    valid, lock = int(stu is not None), int(s["lock"] == "1")
    attend = attend_gate(1, valid, lock)
    gate = {"scan": 1, "valid": valid, "lock": lock, "attend": attend}

    def rec(name, status, reason):
        db().execute("INSERT INTO attendance(session_id,student_id,name,date,time,status,reason) VALUES(?,?,?,?,?,?,?)",
                     (ses["id"], sid, name, date, tstr, status, reason))
        db().commit()
        label = {"Present": "PRESENT", "Flagged": "ANOMALY", "Rejected": "REJECTED"}[status]
        return {"result": label, "name": name, "reason": reason, "gate": gate, "time": tstr}

    if not attend:
        if not valid:
            log_event("INVALID_ID", f"Unknown ID scanned: '{sid[:30]}'")
            return rec("Unknown", "Rejected", "ID is not registered")
        return rec(stu["name"], "Rejected", "System is locked by the admin")

    name, x = stu["name"], tmin(tstr)
    prev = db().execute("SELECT time FROM attendance WHERE session_id=? AND student_id=? AND status='Present' "
                        "ORDER BY id LIMIT 1", (ses["id"], sid)).fetchone()
    if prev:                                                        # rule 1: duplicate
        gap, w = x - tmin(prev["time"]), float(s["dup_window"])
        if gap <= w:
            return rec(name, "Flagged", f"Scanned twice within {w:g} minutes (gap {gap:.1f} min)")
        return rec(name, "Flagged", f"Already marked present in this session at {prev['time'][:5]}")
    late = x - tmin(ses["start_time"])
    if late > float(s["late_limit"]):                               # rule 2: odd time
        return rec(name, "Flagged", f"Late entry: {late:.0f} min after class start (limit {s['late_limit']} min)")
    mean, sd, _ = lateness_stats()                                  # rule 3: statistical outlier
    if mean is not None:
        z = (late - mean) / sd
        if abs(z) > float(s["z"]):
            return rec(name, "Flagged", f"Statistical outlier: {late:.0f} min after start, usual {mean:.0f} (z = {z:.1f})")
    return rec(name, "Present", "Normal entry")


# ------------------------------------------------------------ sessions (teacher/admin)
@app.route("/sessions")
@login_required("admin", "teacher")
def sessions():
    codes, ph = codes_and_marks()
    rows = db().execute(
        f"SELECT s.*, (SELECT COUNT(DISTINCT student_id) FROM attendance a WHERE a.session_id=s.id AND a.status='Present') present "
        f"FROM sessions s WHERE s.subject IN ({ph}) ORDER BY s.id DESC LIMIT 60", codes).fetchall()
    return render_template("sessions.html", subs=my_subjects(), rows=rows)


def start_session(sub):
    """Open a session for a subject (or return the one already open)."""
    ex = db().execute("SELECT id FROM sessions WHERE subject=? AND status='open'", (sub["code"],)).fetchone()
    if ex:
        return ex["id"], False
    now = datetime.now()
    cur = db().execute("INSERT INTO sessions(subject,teacher_id,date,start_time,status) VALUES(?,?,?,?,'open')",
                       (sub["code"], sub["teacher_id"], now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S")))
    db().commit()
    log_event("SESSION_START", f"{sub['code']} session #{cur.lastrowid}", session["user"])
    return cur.lastrowid, True


@app.route("/sessions/start", methods=["POST"])
@login_required("admin", "teacher")
def session_start():
    code = request.form.get("subject", "")
    sub = next((r for r in my_subjects() if r["code"] == code), None)
    if not sub:
        flash("Choose one of your subjects.", "err")
        return redirect(url_for("sessions"))
    sid, created = start_session(sub)
    if not created:
        flash("This subject already has an open session.", "ok")
    return redirect(url_for("session_live", sid=sid))


# ---- Check-in Station: pick a class, scan a student QR (webcam) or type an ID
@app.route("/station")
@login_required("admin", "teacher")
def station():
    open_ids = {r["subject"]: r["id"] for r in db().execute("SELECT subject,id FROM sessions WHERE status='open'")}
    return render_template("station.html", subs=my_subjects(), open_ids=open_ids)


@app.route("/api/station/scan", methods=["POST"])
def api_station_scan():
    if session.get("role") not in ("admin", "teacher"):
        return jsonify(error="Login required"), 401
    data = request.get_json(silent=True) or {}
    sub = next((r for r in my_subjects() if r["code"] == str(data.get("subject", ""))), None)
    sc = str(data.get("id", "")).strip().upper()[:40]
    if not sub or not sc:
        return jsonify(error="Choose a class and enter a student ID."), 400
    sid, _ = start_session(sub)                      # starts the class session on the first check-in
    ses = db().execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    res = process_scan(sc, ses)
    res.update(session_id=sid, subject=sub["code"])
    return jsonify(res)


@app.route("/session/<int:sid>")
@login_required("admin", "teacher")
def session_live(sid):
    ses = get_ses(sid) or abort(404)
    sub = db().execute("SELECT * FROM subjects WHERE code=?", (ses["subject"],)).fetchone()
    return render_template("session.html", ses=ses, sub=sub, url=base_url(), rotate=rotate_secs())


@app.route("/session/<int:sid>/end", methods=["POST"])
@login_required("admin", "teacher")
def session_end(sid):
    ses = get_ses(sid) or abort(404)
    db().execute("UPDATE sessions SET status='closed', end_time=? WHERE id=?",
                 (datetime.now().strftime("%H:%M:%S"), sid))
    db().commit()
    log_event("SESSION_END", f"{ses['subject']} session #{sid}", session["user"])
    flash("Session ended.", "ok")
    return redirect(url_for("report_session", sid=sid))


@app.route("/session/<int:sid>/qr.png")
@login_required("admin", "teacher")
def session_qr(sid):
    ses = get_ses(sid)
    if not ses or ses["status"] != "open":
        abort(404)
    buf = io.BytesIO()
    qrcode.make(f"{base_url()}/checkin/{sid}/{make_token(sid, cur_win())}", box_size=8, border=2).save(buf, "PNG")
    buf.seek(0)
    resp = send_file(buf, mimetype="image/png")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/api/session/<int:sid>/live")
def api_live(sid):
    ses = get_ses(sid)
    if not ses:
        return jsonify(error="Not allowed"), 403
    r = rotate_secs()
    rows = db().execute("SELECT time,student_id,name,status,reason FROM attendance WHERE session_id=? "
                        "ORDER BY id DESC LIMIT 100", (sid,)).fetchall()
    cnt = {k: n for k, n in db().execute("SELECT status, COUNT(*) FROM attendance WHERE session_id=? GROUP BY status", (sid,))}
    return jsonify(win=cur_win(), left=r - int(time.time() % r), status=ses["status"], counts=cnt,
                   rows=[dict(x) for x in rows])


@app.route("/api/session/<int:sid>/scan", methods=["POST"])
def api_scan(sid):
    ses = get_ses(sid)
    if not ses:
        return jsonify(error="Not allowed"), 403
    if ses["status"] != "open":
        return jsonify(error="Session is closed"), 400
    sc = str((request.get_json(silent=True) or {}).get("id", "")).strip().upper()[:40]
    if not sc:
        return jsonify(error="Empty ID"), 400
    return jsonify(process_scan(sc, ses))


# ---- student check-in via rotating QR (student scans the teacher's screen with phone camera)
@app.route("/checkin/<int:sid>/<tok>")
def checkin(sid, tok):
    if session.get("role") != "student":
        return redirect(url_for("login", next=request.path))
    ses = db().execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not ses or ses["status"] != "open":
        return render_template("checkin.html", ok=False, msg="This class session is closed or does not exist.")
    if not token_ok(sid, tok):
        log_event("BAD_QR_TOKEN", f"Expired or forged QR for session #{sid}", session["user"])
        return render_template("checkin.html", ok=False, msg="This QR code has expired. Scan the code on the screen again.")
    return render_template("checkin.html", ok=True, r=process_scan(session["user"], ses), ses=ses)


# ------------------------------------------------------------ reports (session-wise)
def session_table(sid):
    """Every student with their outcome in one session (Present / Flagged / Absent)."""
    recs = db().execute("SELECT * FROM attendance WHERE session_id=? ORDER BY id", (sid,)).fetchall()
    best = {}
    for r in recs:
        if r["status"] == "Rejected":
            continue
        cur = best.get(r["student_id"])
        if cur is None or (cur["status"] == "Flagged" and r["status"] == "Present"):
            best[r["student_id"]] = r
    out = []
    for st in db().execute("SELECT student_id,name FROM students ORDER BY student_id"):
        r = best.get(st["student_id"])
        out.append({"id": st["student_id"], "name": st["name"], "status": r["status"] if r else "Absent",
                    "time": r["time"] if r else "", "reason": r["reason"] if r else ""})
    return out


def subject_summary(code):
    return db().execute(
        "SELECT st.student_id, st.name, COUNT(DISTINCT p.session_id) att FROM students st LEFT JOIN "
        "(SELECT a.student_id, a.session_id FROM attendance a JOIN sessions s ON s.id=a.session_id "
        " WHERE s.subject=? AND a.status='Present') p ON p.student_id=st.student_id "
        "GROUP BY st.student_id ORDER BY st.student_id", (code,)).fetchall()


@app.route("/reports")
@login_required("admin", "teacher")
def reports():
    subs = my_subjects()
    codes = [r["code"] for r in subs]
    code = request.args.get("subject", codes[0] if codes else "")
    if code not in codes:
        code = codes[0] if codes else ""
    total = db().execute("SELECT COUNT(*) FROM students").fetchone()[0]
    srows = db().execute(
        "SELECT s.*, COUNT(DISTINCT CASE WHEN a.status='Present' THEN a.student_id END) present, "
        "COALESCE(SUM(a.status='Flagged'),0) flagged, COALESCE(SUM(a.status='Rejected'),0) rejected "
        "FROM sessions s LEFT JOIN attendance a ON a.session_id=s.id WHERE s.subject=? GROUP BY s.id ORDER BY s.id DESC",
        (code,)).fetchall()
    return render_template("reports.html", subs=subs, code=code, srows=srows, per=subject_summary(code),
                           total=total, n=len(srows))


@app.route("/report/<int:sid>")
@login_required("admin", "teacher")
def report_session(sid):
    ses = get_ses(sid) or abort(404)
    rows = session_table(sid)
    c = {k: sum(1 for r in rows if r["status"] == k) for k in ("Present", "Flagged", "Absent")}
    return render_template("report_session.html", ses=ses, rows=rows, c=c)


def csv_response(name, header, rows):
    safe = lambda v: "'" + str(v) if str(v)[:1] in ("=", "+", "-", "@") else v     # blocks formula injection
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(header)
    for r in rows:
        w.writerow([safe(c) for c in r])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={name}"})


@app.route("/export/session/<int:sid>.csv")
@login_required("admin", "teacher")
def export_session(sid):
    ses = get_ses(sid) or abort(404)
    return csv_response(f"{ses['subject']}_session{sid}_{ses['date']}.csv", ["student_id", "name", "status", "time", "reason"],
                        [[r["id"], r["name"], r["status"], r["time"], r["reason"]] for r in session_table(sid)])


@app.route("/export/subject/<code>.csv")
@login_required("admin", "teacher")
def export_subject(code):
    if code not in [r["code"] for r in my_subjects()]:
        abort(404)
    n = db().execute("SELECT COUNT(*) FROM sessions WHERE subject=?", (code,)).fetchone()[0]
    return csv_response(f"{code}_attendance_summary.csv", ["student_id", "name", "sessions_attended", "total_sessions", "percent"],
                        [[r["student_id"], r["name"], r["att"], n, round(100 * r["att"] / n) if n else 0]
                         for r in subject_summary(code)])


# ------------------------------------------------------------ admin: dashboard, alerts
@app.route("/dashboard")
@login_required("admin")
def dashboard():
    today = datetime.now().strftime("%Y-%m-%d")
    date = request.args.get("date", today)
    q, status, subj = request.args.get("q", "").strip(), request.args.get("status", ""), request.args.get("subject", "")
    where, p = ["1=1"], []
    if date:
        where.append("a.date=?"); p.append(date)
    if status in ("Present", "Flagged", "Rejected"):
        where.append("a.status=?"); p.append(status)
    if subj:
        where.append("s.subject=?"); p.append(subj)
    if q:
        where.append("(a.student_id LIKE ? OR a.name LIKE ?)"); p += [f"%{q}%"] * 2
    rows = db().execute("SELECT a.*, s.subject FROM attendance a LEFT JOIN sessions s ON s.id=a.session_id "
                        f"WHERE {' AND '.join(where)} ORDER BY a.id DESC LIMIT 500", p).fetchall()
    cnt = {r["status"]: r["n"] for r in db().execute(
        "SELECT status, COUNT(*) n FROM attendance WHERE (date=? OR ?='') GROUP BY status", (date, date))}
    return render_template("dashboard.html", rows=rows, cnt=cnt, date=date, q=q, status=status, subj=subj,
                           total=db().execute("SELECT COUNT(*) FROM students").fetchone()[0],
                           subs=db().execute("SELECT code FROM subjects ORDER BY code").fetchall(), s=get_settings())


@app.route("/alerts")
@login_required("admin", "teacher")
def alerts():
    show = request.args.get("show", "pending")
    codes, ph = codes_and_marks()
    base = f"FROM attendance a JOIN sessions s ON s.id=a.session_id WHERE a.status='Flagged' AND s.subject IN ({ph})"
    rows = db().execute(f"SELECT a.*, s.subject {base}" + (" AND a.review='pending'" if show == "pending" else "")
                        + " ORDER BY a.id DESC", codes).fetchall()
    c = {r[0]: r[1] for r in db().execute(f"SELECT a.review, COUNT(*) {base} GROUP BY a.review", codes)}
    done = c.get("reviewed", 0) + c.get("false_alarm", 0)
    return render_template("alerts.html", rows=rows, c=c, show=show,
                           rate=round(100 * c.get("false_alarm", 0) / done) if done else None)


@app.route("/alerts/<int:aid>/<action>", methods=["POST"])
@login_required("admin", "teacher")
def review(aid, action):
    codes, ph = codes_and_marks()
    if action in ("reviewed", "false_alarm", "pending"):
        db().execute(f"UPDATE attendance SET review=? WHERE id=? AND status='Flagged' AND session_id IN "
                     f"(SELECT id FROM sessions WHERE subject IN ({ph}))", [action, aid] + codes)
        db().commit()
        log_event("ALERT_REVIEW", f"Alert #{aid} marked {action}", session["user"])
    return redirect(request.referrer or url_for("alerts"))


# ------------------------------------------------------------ admin: students
@app.route("/students")
@login_required("admin")
def students():
    return render_template("students.html", rows=db().execute("SELECT * FROM students ORDER BY student_id").fetchall())


def add_student(sid, name, branch):
    sid = sid.strip().upper()
    if not ID_RE.match(sid) or not name.strip():
        return False
    s, h = hash_pin("0000")
    cur = db().execute("INSERT OR IGNORE INTO students VALUES(?,?,?,?,?)", (sid, name.strip()[:60], branch.strip()[:30], s, h))
    return cur.rowcount == 1


@app.route("/students/add", methods=["POST"])
@login_required("admin")
def student_add():
    ok = add_student(request.form.get("student_id", ""), request.form.get("name", ""), request.form.get("branch", ""))
    db().commit()
    flash("Student added (default PIN 0000)." if ok else "Could not add: ID missing, invalid, or already registered.", "ok" if ok else "err")
    return redirect(url_for("students"))


@app.route("/students/<sid>/edit", methods=["POST"])
@login_required("admin")
def student_edit(sid):
    db().execute("UPDATE students SET name=?, branch=? WHERE student_id=?",
                 (request.form.get("name", "").strip()[:60], request.form.get("branch", "").strip()[:30], sid))
    db().commit()
    flash("Student updated.", "ok")
    return redirect(url_for("students"))


@app.route("/students/<sid>/delete", methods=["POST"])
@login_required("admin")
def student_delete(sid):
    db().execute("DELETE FROM students WHERE student_id=?", (sid,))
    db().commit()
    log_event("STUDENT_REMOVED", sid, session["user"])
    flash(f"{sid} removed. Past attendance records are kept.", "ok")
    return redirect(url_for("students"))


@app.route("/students/import", methods=["POST"])
@login_required("admin")
def student_import():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith(".csv"):
        flash("Choose a .csv file with columns student_id,name,branch.", "err")
        return redirect(url_for("students"))
    added = skipped = 0
    try:
        for r in csv.DictReader(io.TextIOWrapper(f.stream, encoding="utf-8-sig")):
            if add_student(r.get("student_id", ""), r.get("name", ""), r.get("branch", "") or ""):
                added += 1
            else:
                skipped += 1
        db().commit()
        flash(f"Import finished: {added} added, {skipped} skipped.", "ok")
    except Exception:
        flash("Could not read that file. Check the header: student_id,name,branch.", "err")
    return redirect(url_for("students"))


@app.route("/qr/<sid>.png")
@login_required("admin", "student")
def qr(sid):
    if session["role"] == "student" and session["user"] != sid:
        abort(403)
    if not db().execute("SELECT 1 FROM students WHERE student_id=?", (sid,)).fetchone():
        abort(404)
    buf = io.BytesIO()
    qrcode.make(sid).save(buf, "PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png", as_attachment=request.args.get("dl") == "1", download_name=f"{sid}.png")


# ------------------------------------------------------------ admin: teachers & subjects
@app.route("/teachers")
@login_required("admin")
def teachers():
    return render_template("teachers.html", teachers=db().execute("SELECT * FROM teachers ORDER BY teacher_id").fetchall(),
                           subs=db().execute("SELECT s.*, t.name tname FROM subjects s LEFT JOIN teachers t "
                                             "ON t.teacher_id=s.teacher_id ORDER BY s.code").fetchall())


@app.route("/teachers/add", methods=["POST"])
@login_required("admin")
def teacher_add():
    tid, name = request.form.get("teacher_id", "").strip().upper(), request.form.get("name", "").strip()[:60]
    s, h = hash_pin("0000")
    ok = bool(ID_RE.match(tid) and name) and db().execute("INSERT OR IGNORE INTO teachers VALUES(?,?,?,?)", (tid, name, s, h)).rowcount == 1
    db().commit()
    flash("Teacher added (default PIN 0000)." if ok else "Could not add teacher: invalid or duplicate ID.", "ok" if ok else "err")
    return redirect(url_for("teachers"))


@app.route("/subjects/add", methods=["POST"])
@login_required("admin")
def subject_add():
    code, name, tid = (request.form.get(k, "").strip() for k in ("code", "name", "teacher_id"))
    code = code.upper()
    ok = bool(ID_RE.match(code) and name and db().execute("SELECT 1 FROM teachers WHERE teacher_id=?", (tid,)).fetchone())
    ok = ok and db().execute("INSERT OR IGNORE INTO subjects VALUES(?,?,?)", (code, name[:80], tid)).rowcount == 1
    db().commit()
    flash("Subject added." if ok else "Could not add subject: invalid or duplicate code.", "ok" if ok else "err")
    return redirect(url_for("teachers"))


@app.route("/subjects/<code>/delete", methods=["POST"])
@login_required("admin")
def subject_delete(code):
    db().execute("DELETE FROM subjects WHERE code=?", (code,))
    db().commit()
    flash("Subject removed. Its old sessions are kept.", "ok")
    return redirect(url_for("teachers"))


@app.route("/reset/<kind>/<uid>", methods=["POST"])
@login_required("admin")
def reset_pin(kind, uid):
    table, col = {"teacher": ("teachers", "teacher_id"), "student": ("students", "student_id")}.get(kind) or abort(404)
    s, h = hash_pin("0000")
    db().execute(f"UPDATE {table} SET salt=?, hash=? WHERE {col}=?", (s, h, uid))
    db().commit()
    log_event("PIN_RESET", f"{kind} {uid} reset to default", session["user"])
    flash(f"PIN for {uid} reset to 0000.", "ok")
    return redirect(url_for("students" if kind == "student" else "teachers"))


# ------------------------------------------------------------ admin: analytics, security, settings
@app.route("/analytics")
@login_required("admin")
def analytics():
    mean, sd, xs = lateness_stats()
    hist = {"labels": [], "counts": [], "meanIdx": None, "meanLabel": ""}
    if xs:
        lo, hi = int(min(xs) // 5) * 5, int(max(xs) // 5) * 5
        counts = [0] * ((hi - lo) // 5 + 1)
        for x in xs:
            counts[int((x - lo) // 5)] += 1
        hist.update(labels=[f"{lo + 5 * i}-{lo + 5 * i + 5}" for i in range(len(counts))], counts=counts)
        if mean is not None:
            hist.update(meanIdx=(mean - lo) / 5 - 0.5, meanLabel=f"{mean:.1f} min")
    trend = [[r["date"], r["n"]] for r in db().execute(
        "SELECT date, COUNT(*) n FROM attendance WHERE status='Present' GROUP BY date ORDER BY date")]
    total = db().execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    per = db().execute("SELECT st.student_id, st.name, COUNT(DISTINCT a.session_id) d FROM students st LEFT JOIN attendance a "
                       "ON a.student_id=st.student_id AND a.status='Present' GROUP BY st.student_id ORDER BY st.student_id").fetchall()
    z = float(get_settings()["z"])
    band = (f"{mean - z * sd:.0f}", f"{mean + z * sd:.0f}") if mean is not None else None
    return render_template("analytics.html", mean=mean, sd=sd, n=len(xs), z=z, band=band, hist=hist, trend=trend, total=total, per=per)


@app.route("/security")
@login_required("admin")
def security():
    return render_template("security.html", rows=db().execute("SELECT * FROM security_log ORDER BY id DESC LIMIT 300").fetchall())


@app.route("/settings", methods=["GET", "POST"])
@login_required("admin")
def settings():
    if request.method == "POST":
        f = request.form
        try:
            ll, dw, z, rot = float(f["late_limit"]), float(f["dup_window"]), float(f["z"]), float(f["rotate"])
            bu = f.get("base_url", "").strip().rstrip("/")
            if not (1 <= ll <= 180 and 0 < dw <= 120 and 0.5 <= z <= 5 and 5 <= rot <= 120 and (bu == "" or URL_RE.match(bu))):
                raise ValueError
        except Exception:
            flash("Invalid values. Late limit 1-180, duplicate window 1-120, Z 0.5-5, rotation 5-120 s, URL like http://192.168.1.5:5000.", "err")
            return redirect(url_for("settings"))
        vals = {"late_limit": f"{ll:g}", "dup_window": f"{dw:g}", "z": f"{z:g}", "rotate": f"{rot:g}",
                "base_url": bu, "lock": "1" if f.get("lock") else "0"}
        for k, v in vals.items():
            db().execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
        db().commit()
        log_event("SETTINGS_CHANGED", str(vals), session["user"])
        flash("Settings saved.", "ok")
        return redirect(url_for("settings"))
    return render_template("settings.html", s=get_settings(), ip=lan_ip(), today=datetime.now().strftime("%Y-%m-%d"))


@app.route("/settings/pin", methods=["POST"])
@login_required("admin")
def change_pin():
    row = db().execute("SELECT salt,hash FROM admins WHERE username=?", (session["user"],)).fetchone()
    new = request.form.get("new", "")
    if not check_pin(request.form.get("current", ""), row["salt"], row["hash"]):
        log_event("PIN_CHANGE_FAILED", "Wrong current PIN", session["user"])
        flash("Current PIN is wrong.", "err")
    elif not re.fullmatch(r"\d{4,8}", new):
        flash("New PIN must be 4 to 8 digits.", "err")
    else:
        s, h = hash_pin(new)
        db().execute("UPDATE admins SET salt=?, hash=? WHERE username=?", (s, h, session["user"]))
        db().commit()
        log_event("PIN_CHANGED", "Admin PIN updated", session["user"])
        flash("PIN changed.", "ok")
    return redirect(url_for("settings"))


@app.route("/export")
@login_required("admin")
def export():
    a, b = request.args.get("from", "0000-01-01"), request.args.get("to", "9999-12-31")
    rows = db().execute("SELECT a.student_id,a.name,s.subject,a.date,a.time,a.status,a.reason,a.review FROM attendance a "
                        "LEFT JOIN sessions s ON s.id=a.session_id WHERE a.date BETWEEN ? AND ? ORDER BY a.date,a.time", (a, b)).fetchall()
    log_event("EXPORT", f"{len(rows)} rows, {a} to {b}", session["user"])
    return csv_response(f"attendance_{a}_to_{b}.csv", ["student_id", "name", "subject", "date", "time", "status", "reason", "review"], rows)


# ------------------------------------------------------------ student portal
@app.route("/me")
@login_required("student")
def me():
    sid = session["user"]
    stu = db().execute("SELECT * FROM students WHERE student_id=?", (sid,)).fetchone()
    if not stu:
        session.clear()
        return redirect(url_for("login"))
    subj = db().execute(
        "SELECT sub.code, sub.name, COUNT(DISTINCT ses.id) total, "
        "COUNT(DISTINCT CASE WHEN a.status='Present' AND a.student_id=? THEN ses.id END) mine "
        "FROM subjects sub LEFT JOIN sessions ses ON ses.subject=sub.code LEFT JOIN attendance a ON a.session_id=ses.id "
        "GROUP BY sub.code ORDER BY sub.code", (sid,)).fetchall()
    rows = db().execute("SELECT a.*, s.subject FROM attendance a LEFT JOIN sessions s ON s.id=a.session_id "
                        "WHERE a.student_id=? ORDER BY a.id DESC LIMIT 100", (sid,)).fetchall()
    tot, mine = sum(r["total"] for r in subj), sum(r["mine"] for r in subj)
    return render_template("me.html", stu=stu, subj=subj, rows=rows, pct=round(100 * mine / tot) if tot else 0,
                           flags=[r for r in rows if r["status"] == "Flagged"])


init_db()
if __name__ == "__main__":
    print(f"Teacher/admin PC:  http://127.0.0.1:5000\nStudent phones:    http://{lan_ip()}:5000  (same Wi-Fi)")
    app.run(host="0.0.0.0", port=5000, debug=False)
