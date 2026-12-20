"""Scholarship Finder India - Stage 1 (auth, profile, rule-based eligibility, details)."""
import os, csv, sqlite3, secrets, re
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(16)),
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  MAX_CONTENT_LENGTH=2 * 1024 * 1024)
DB = os.path.join(BASE, "scholarship.db")

STATES = ["Andhra Pradesh","Arunachal Pradesh","Assam","Bihar","Chhattisgarh","Goa","Gujarat","Haryana","Himachal Pradesh","Jharkhand","Karnataka","Kerala","Madhya Pradesh","Maharashtra","Manipur","Meghalaya","Mizoram","Nagaland","Odisha","Punjab","Rajasthan","Sikkim","Tamil Nadu","Telangana","Tripura","Uttar Pradesh","Uttarakhand","West Bengal"]
UTS = ["Andaman and Nicobar Islands","Chandigarh","Dadra and Nagar Haveli and Daman and Diu","Delhi","Jammu and Kashmir","Ladakh","Lakshadweep","Puducherry"]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'student');
    CREATE TABLE IF NOT EXISTS profiles(user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      full_name TEXT, age INTEGER, state TEXT, medium TEXT, community TEXT, disability TEXT,
      income INTEGER, gender TEXT, course TEXT, level TEXT);
    CREATE TABLE IF NOT EXISTS schemes(id INTEGER PRIMARY KEY, name TEXT UNIQUE, category TEXT, state TEXT,
      department TEXT, description TEXT, min_age INTEGER, max_age INTEGER, max_income INTEGER, community TEXT,
      gender TEXT, medium TEXT, disability TEXT, course TEXT, level TEXT, docs TEXT, website TEXT,
      verified INTEGER DEFAULT 0, active INTEGER DEFAULT 1);""")
    if not c.execute("SELECT 1 FROM schemes").fetchone():
        with open(os.path.join(BASE, "data", "sample_schemes.csv"), encoding="utf-8") as f:
            for r in csv.DictReader(f):
                cols = list(r.keys())
                c.execute(f"INSERT INTO schemes({','.join(cols)}) VALUES({','.join('?'*len(cols))})", list(r.values()))
    c.commit(); c.close()

# ---- CSRF ----
@app.before_request
def csrf_protect():
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("_csrf", ""), session.get("_csrf", "x")):
            abort(400, "Invalid form token. Please reload the page and try again.")
@app.context_processor
def inject():
    session.setdefault("_csrf", secrets.token_hex(16))
    return dict(csrf=session["_csrf"], user_name=session.get("name"), STATES=STATES, UTS=UTS)

def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if "uid" not in session:
            flash("Please log in to continue."); return redirect(url_for("login"))
        return f(*a, **k)
    return w

# ---- Rule-based eligibility (real logic, separate from ML) ----
def ok(rule, value):
    opts = [x.strip() for x in str(rule).split("|")]
    return "Any" in opts or value.lower() in [o.lower() for o in opts]

def check(s, p):
    """Return (matched, reasons). Reasons explain every criterion."""
    why, good = [], True
    def step(passed, yes, no):
        nonlocal good
        why.append(("✓ " if passed else "✗ ") + (yes if passed else no)); good = good and passed
    if s["category"] != "Central":
        step(s["state"] == p["state"], f"Open to {p['state']} residents", f"Only for {s['state']}")
    if s["max_income"]: step(p["income"] <= s["max_income"], f"Income within ₹{s['max_income']:,}", f"Income above ₹{s['max_income']:,}")
    if s["min_age"] or s["max_age"]:
        step((not s["min_age"] or p["age"] >= s["min_age"]) and (not s["max_age"] or p["age"] <= s["max_age"]), "Age within range", "Age outside range")
    for key, label in [("community","Community"),("gender","Gender"),("medium","Medium"),("disability","Disability status"),("level","Education level")]:
        pv = {"community":p["community"],"gender":p["gender"],"medium":p["medium"],"disability":p["disability"],"level":p["level"]}[key]
        if s[key] != "Any": step(ok(s[key], pv), f"{label} matches", f"{label} must be {s[key].replace('|',' / ')}")
    if s["course"] != "Any": step(ok(s["course"], p["course"]), "Course matches", f"Course must be {s['course'].replace('|',' / ')}")
    return good, why

def profile_of(uid):
    return db().execute("SELECT * FROM profiles WHERE user_id=?", (uid,)).fetchone()

# ---- Routes ----
@app.route("/")
def index():
    pop = db().execute("SELECT name,category FROM schemes WHERE active=1").fetchall()
    return render_template("index.html", pop=pop)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        n, e = request.form["name"].strip(), request.form["email"].strip().lower()
        pw, cf = request.form["password"], request.form["confirm"]
        err = None
        if len(n) < 2: err = "Enter your full name."
        elif not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", e): err = "Enter a valid email address."
        elif len(pw) < 8: err = "Password needs at least 8 characters."
        elif pw != cf: err = "Passwords do not match."
        elif db().execute("SELECT 1 FROM users WHERE email=?", (e,)).fetchone(): err = "This email is already registered. Try logging in."
        if err: flash(err)
        else:
            db().execute("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)", (n, e, generate_password_hash(pw))); db().commit()
            flash("Account created. Please log in."); return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE email=?", (request.form["email"].strip().lower(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form["password"]):
            session.clear(); session.update(uid=u["id"], name=u["name"], role=u["role"])
            return redirect(url_for("profile"))
        flash("Email or password is incorrect.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("index"))

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    p = profile_of(session["uid"])
    if request.method == "POST":
        f = request.form
        try: age, inc = int(f["age"]), int(f["income"])
        except ValueError: age = inc = -1
        if not (5 <= age <= 60): flash("Enter an age between 5 and 60.")
        elif inc < 0: flash("Enter annual family income as a number in rupees.")
        elif f["state"] not in STATES + UTS: flash("Choose your State or Union Territory.")
        else:
            vals = (session["uid"], f["full_name"].strip(), age, f["state"], f["medium"], f["community"], f["disability"], inc, f["gender"], f["course"].strip(), f["level"])
            db().execute("INSERT OR REPLACE INTO profiles VALUES(?,?,?,?,?,?,?,?,?,?,?)", vals); db().commit()
            return redirect(url_for("results") if "find" in f else url_for("profile"))
    return render_template("profile.html", p=p)

@app.route("/results")
@login_required
def results():
    p = profile_of(session["uid"])
    if not p:
        flash("Complete your profile to see matching scholarships."); return redirect(url_for("profile"))
    kind = "UT" if p["state"] in UTS else "State"
    rows = db().execute("SELECT * FROM schemes WHERE active=1").fetchall()
    out = {"State/UT": [], "Central": []}
    for s in rows:
        good, why = check(s, p)
        if good: out["Central" if s["category"] == "Central" else "State/UT"].append((s, why))
    return render_template("results.html", p=p, out=out, kind=kind, total=sum(len(v) for v in out.values()))

@app.route("/scheme/<int:sid>")
def details(sid):
    s = db().execute("SELECT * FROM schemes WHERE id=?", (sid,)).fetchone() or abort(404)
    return render_template("details.html", s=s)

with app.app_context(): init_db()
if __name__ == "__main__": app.run(debug=True)
