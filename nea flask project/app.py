import os
import re
import io
import base64
import secrets
import smtplib
from email.mime.text import MIMEText
from datetime import *
from functools import wraps

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

import mysql.connector
from flask import Flask, render_template, request, redirect, url_for, session, g
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")


MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "localhost"),
    "port": int(os.environ.get("MYSQL_PORT", 3306)),
    "user": os.environ.get("MYSQL_USER", "emission_user"),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DB", "emission_db"),
    "autocommit": True,
}

NATIONAL_DAILY_AVERAGES = {
    "Transport": 3100 / 365,
    "Food": 2800 / 365,
    "Energy Usage": 2200 / 365,
}

UK_ANNUAL_KG = {"Transport": 3100, "Food": 2800, "Energy Usage": 2200}

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,30}$")
GMAIL_USER = os.environ.get("GMAIL_USER", "")
GMAIL_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "")

# currently logged-in user
class User:

    def __init__(self, user_id, username):
        self.user_id = user_id
        self.username = username

# checks if logged in
    def is_authenticated(self):
        return self.user_id is not None

    def __str__(self):
        return self.username or ""

# stores  result of calculation
class EmissionRecord:

    def __init__(self, category, quantity, total_co2):
        self.category = category
        self.quantity = round(quantity, 3)
        self.total_co2 = round(total_co2, 5)

# checks if record higher than average
    def above_average(self, daily_average):
        return self.total_co2 > daily_average

    def __str__(self):
        return f"{self.category}: {self.quantity} units = {self.total_co2} kg CO2e"

# one time password reset token
class PasswordResetToken:

    def __init__(self, user_id):
        self.user_id = user_id
        self.token = secrets.token_urlsafe(32)
        self.expires_at = datetime.now() + timedelta(hours=1)

# checks if token expired
    def is_expired(self):
        return datetime.now() > self.expires_at
#  token
    def save(self):
        execute(
            "INSERT INTO PasswordResetTokens (UserID, Token, ExpiresAt) VALUES (%s, %s, %s)",
            (self.user_id, self.token, self.expires_at),
        )


# opens database connection
def get_db():
    if "database" not in g:
        try:
            g.database = mysql.connector.connect(**MYSQL_CONFIG)
        except mysql.connector.Error as e:
            raise RuntimeError(f"Database connection failed: {e}")
    return g.database


# closes database connection
@app.teardown_appcontext
def close_db(_):
    database = g.pop("database", None)
    if database is not None:
        try:
            database.close()
        except Exception:
            pass


# returns row
def query_one(sql, params=()):
    try:
        connection = get_db()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(sql, params)
        row = cursor.fetchone()
        cursor.close()
        return row
    except mysql.connector.Error as e:
        raise RuntimeError(f"Query failed: {e}")


# returns all rows
def query_all(sql, params=()):
    try:
        connection = get_db()
        cursor = connection.cursor(dictionary=True)
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.close()
        return rows
    except mysql.connector.Error as e:
        raise RuntimeError(f"Query failed: {e}")


# runs INSERT, UPDATE or DELETE query
def execute(sql, params=()):
    try:
        connection = get_db()
        cursor = connection.cursor()
        cursor.execute(sql, params)
        last_id = cursor.lastrowid
        cursor.close()
        return int(last_id) if last_id else 0
    except mysql.connector.Error as e:
        raise RuntimeError(f"Execute failed: {e}")


# redirects to log-in
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        current_user = User(session.get("user_id"), session.get("username"))
        if not current_user.is_authenticated():
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# validates signup form fields
def validate_signup_form(username, email, password):
    if not USERNAME_PATTERN.match(username):
        return "Username must be 3-30 chars (letters, numbers, underscore)."
    if "@" not in email or len(email) > 256:
        return "Please enter a valid email."
    if len(password) < 8:
        return "Password must be at least 8 characters."
    return None


# logs in a user and starts their session
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        try:
            row = query_one(
                "SELECT UserID, Username, Password FROM Users WHERE Username = %s OR Email = %s",
                (identifier, identifier),
            )
        except RuntimeError:
            return render_template("home.html", error="Could not connect to the database. Please try again.")

        if not row or not check_password_hash(row["Password"], password):
            return render_template("home.html", error="Invalid username/email or password.")

        user = User(int(row["UserID"]), row["Username"])
        session.clear()
        session["user_id"] = user.user_id
        session["username"] = user.username
        return redirect(url_for("welcome"))

    return render_template("home.html")


# registers a new user account
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        if password != confirm:
            return render_template("signup.html", error="Passwords do not match.")

        validation_error = validate_signup_form(username, email, password)
        if validation_error:
            return render_template("signup.html", error=validation_error)

        try:
            already_taken = query_one(
                "SELECT 1 FROM Users WHERE Username = %s OR Email = %s",
                (username, email),
            )
            if already_taken:
                return render_template("signup.html", error="Username or email already taken.")

            password_hash = generate_password_hash(password)
            user_id = execute(
                "INSERT INTO Users (Username, Password, Email) VALUES (%s, %s, %s)",
                (username, password_hash, email),
            )
        except RuntimeError:
            return render_template("signup.html", error="Could not create account. Please try again.")

        user = User(user_id, username)
        session.clear()
        session["user_id"] = user.user_id
        session["username"] = user.username
        return redirect(url_for("welcome"))

    return render_template("signup.html")


# shows home dashboard
@app.route("/welcome")
@login_required
def welcome():
    return render_template("welcome.html")


# logs out the user
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# calculates quantity and CO2 emissions
def calculate_emissions(category, amount, factor_value, portion_size, average_speed, time_unit, food_entry_type):
    if category == "Transport":
        hours = amount if time_unit == "hours" else amount / 60
        distance_km = hours * average_speed
        return EmissionRecord(category, distance_km, distance_km * factor_value)
    elif category == "Food":
        quantity_kg = amount * portion_size if food_entry_type == "portion" and portion_size else amount
        return EmissionRecord(category, quantity_kg, quantity_kg * factor_value)
    else:
        return EmissionRecord(category, amount, amount * factor_value)


# validates log activity form fields
def validate_log_form(factor_id, input_amount, date_logged):
    if not factor_id or not input_amount or not date_logged:
        return None, "Please fill in all fields."
    try:
        amount = float(input_amount)
    except ValueError:
        return None, "Invalid amount entered."
    return amount, None


# linear search through factors list
def find_factor_by_id(factors, factor_id):
    found = False
    result = None
    index = 0
    while not found and index < len(factors):
        if str(factors[index]["FactorID"]) == str(factor_id):
            found = True
            result = factors[index]
        index += 1
    return result


# inserts new activity log entry into database
def save_activity_log(user_id, factor_id, quantity, total_emissions, date_logged):
    return execute(
        "INSERT INTO ActivityLog (UserID, FactorID, Quantity, TotalEmissions, DateLogged) VALUES (%s, %s, %s, %s, %s)",
        (user_id, factor_id, quantity, total_emissions, date_logged),
    )


# logs an activity and calculates its CO2 emissions
@app.route("/log_activity", methods=["GET", "POST"])
@login_required
def log_activity():
    try:
        factors = query_all("""
            SELECT ef.FactorID, ef.ActivityName, ef.FactorValue,
                   ef.PortionSize, ef.AvgSpeed,
                   c.CategoryName, u.UnitName
            FROM EmissionFactors ef
            JOIN Category c ON ef.CategoryID = c.CategoryID
            JOIN Unit u ON ef.UnitID = u.UnitID
            ORDER BY c.CategoryName, ef.ActivityName
        """)
    except RuntimeError:
        factors = []

    if request.method == "POST":
        factor_id = request.form.get("factor_id")
        input_amount = request.form.get("amount")
        time_unit = request.form.get("time_unit", "hours")
        food_entry_type = request.form.get("food_entry_type", "portion")
        date_logged = request.form.get("date_logged")

        amount, error = validate_log_form(factor_id, input_amount, date_logged)
        if error:
            return render_template("log_activity.html", factors=factors,
                                   today=date.today().isoformat(), error=error)

        factor = find_factor_by_id(factors, factor_id)
        if not factor:
            return render_template("log_activity.html", factors=factors,
                                   today=date.today().isoformat(),
                                   error="Invalid activity selected.")

        category = factor["CategoryName"]
        factor_value = float(factor["FactorValue"])
        portion_size = float(factor["PortionSize"]) if factor["PortionSize"] else None
        average_speed = float(factor["AvgSpeed"]) if factor["AvgSpeed"] else None
        unit_name = factor["UnitName"]
        activity_name = factor["ActivityName"]

        record = calculate_emissions(
            category, amount, factor_value, portion_size, average_speed, time_unit, food_entry_type
        )

        try:
            save_activity_log(session["user_id"], factor_id, record.quantity, record.total_co2, date_logged)
        except RuntimeError:
            return render_template("log_activity.html", factors=factors,
                                   today=date.today().isoformat(),
                                   error="Failed to save activity. Please try again.")

        return render_template("result.html",
                               activity_name=activity_name,
                               category_name=category,
                               date_logged=date_logged,
                               entered_amount=amount,
                               stored_quantity=record.quantity,
                               unit_name=unit_name,
                               total_emissions=record.total_co2,
                               above_average=record.above_average(NATIONAL_DAILY_AVERAGES.get(category, 0)))

    return render_template("log_activity.html", factors=factors, today=date.today().isoformat())


# returns information for chosen period
def get_period_settings(period):
    daily_total = sum(NATIONAL_DAILY_AVERAGES.values())
    if period == "weekly":
        return "Weekly", daily_total * 7, "UK weekly avg (DEFRA 2022)", "DATE_FORMAT(DateLogged, '%Y - Week %u')"
    elif period == "monthly":
        return "Monthly", daily_total * 30.4, "UK monthly avg (DEFRA 2022)", "DATE_FORMAT(DateLogged, '%b %Y')"
    else:
        return "Daily", daily_total, "UK daily avg (DEFRA 2022)", "DATE_FORMAT(DateLogged, '%Y-%m-%d')"


# creates bar chart
def build_bar_chart(period_data, national_average, national_label, period_label):
    if not period_data:
        return None

    dates = [str(row["Period"]) for row in period_data]
    totals = [float(row["DailyTotal"]) for row in period_data]

    fig, ax = plt.subplots(figsize=(10, 4), facecolor='#0b0b12')
    ax.set_facecolor('#0b0b12')
    ax.bar(dates, totals, color='#7c3aed', edgecolor='#a78bfa', linewidth=0.5)

    ax.axhline(y=national_average, color='#f59e0b', linestyle='--',
               linewidth=1.4, label=national_label)
    ax.legend(facecolor='#1a1a2e', edgecolor='#2a2a3a',
              labelcolor='#f59e0b', fontsize=9, loc='lower right')

    ax.set_xlabel("Period", color='#999999', fontsize=11)
    ax.set_ylabel("kg CO\u2082e", color='#999999', fontsize=11)
    ax.set_title(f"{period_label} CO\u2082 Emissions", color='#ebebeb', fontsize=14, pad=15)
    ax.tick_params(colors='#999999', labelsize=9)
    for spine in ['bottom', 'left']:
        ax.spines[spine].set_color('#2a2a3a')
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()

    image_buffer = io.BytesIO()
    plt.savefig(image_buffer, format='png', facecolor='#0b0b12', dpi=120)
    image_buffer.seek(0)
    bar_chart_url = "data:image/png;base64," + base64.b64encode(image_buffer.read()).decode('utf-8')
    plt.close()
    return bar_chart_url


# compares user's emissions with UK annual averages
def build_comparison(category_data):
    comparison = []
    for row in category_data:
        category_name = row["CategoryName"]
        if category_name in UK_ANNUAL_KG:
            user_total = float(row["CategoryTotal"])
            national_avg = UK_ANNUAL_KG[category_name]
            comparison.append({
                "category": category_name,
                "user_total": user_total,
                "national_annual": national_avg,
                "difference": round(user_total - national_avg, 1),
            })
    return comparison


# fetches period emissions data
def get_period_emissions(user_id, date_expr):
    # date_expr comes from get_period_settings(), not user input, so f-string is safe here
    return query_all(f"""
        SELECT {date_expr} AS Period,
               ROUND(SUM(TotalEmissions), 3) AS DailyTotal
        FROM ActivityLog
        WHERE UserID = %s AND deleted = 0
        GROUP BY Period
        ORDER BY MIN(DateLogged) ASC
    """, (user_id,))


# fetches total emissions
def get_category_emissions(user_id):
    return query_all("""
        SELECT c.CategoryName, ROUND(SUM(al.TotalEmissions), 3) AS CategoryTotal
        FROM ActivityLog al
        JOIN EmissionFactors ef ON al.FactorID = ef.FactorID
        JOIN Category c ON ef.CategoryID = c.CategoryID
        WHERE al.UserID = %s AND al.deleted = 0
        GROUP BY c.CategoryName
    """, (user_id,))


# fetches all non-deleted log entries
def get_log_entries(user_id):
    return query_all("""
        SELECT al.LogID, ef.ActivityName, c.CategoryName,
               al.Quantity, al.TotalEmissions, al.DateLogged
        FROM ActivityLog al
        JOIN EmissionFactors ef ON al.FactorID = ef.FactorID
        JOIN Category c ON ef.CategoryID = c.CategoryID
        WHERE al.UserID = %s AND al.deleted = 0
        ORDER BY al.DateLogged DESC, al.LogID DESC
    """, (user_id,))


# displays user's emissions dashboard
@app.route("/view_emissions")
@login_required
def view_emissions():
    user_id = session["user_id"]
    period = request.args.get("period", "daily")

    period_label, national_ref, national_label, date_expr = get_period_settings(period)

    try:
        period_data = get_period_emissions(user_id, date_expr)
    except RuntimeError:
        period_data = []

    try:
        category_data = get_category_emissions(user_id)
    except RuntimeError:
        category_data = []

    try:
        log_entries = get_log_entries(user_id)
    except RuntimeError:
        log_entries = []

    bar_chart_url = build_bar_chart(period_data, national_ref, national_label, period_label)
    pie_labels = [row["CategoryName"] for row in category_data]
    pie_values = [float(row["CategoryTotal"]) for row in category_data]
    comparison = build_comparison(category_data)

    return render_template("view_emissions.html",
                           bar_chart_url=bar_chart_url,
                           pie_labels=pie_labels,
                           pie_values=pie_values,
                           period=period,
                           comparison=comparison,
                           log_entries=log_entries)


# soft-deletes a log entry
@app.route("/delete_entry/<int:entry_id>", methods=["POST"])
@login_required
def delete_entry(entry_id):
    try:
        execute(
            "UPDATE ActivityLog SET deleted = 1, deleted_at = NOW() WHERE LogID = %s AND UserID = %s",
            (entry_id, session["user_id"]),
        )
    except RuntimeError:
        pass
    return redirect(url_for("view_emissions"))


# shows recently deleted entries
@app.route("/recently_deleted")
@login_required
def recently_deleted():
    try:
        entries = query_all("""
            SELECT al.LogID, ef.ActivityName, c.CategoryName,
                   al.TotalEmissions, al.DateLogged, al.deleted_at
            FROM ActivityLog al
            JOIN EmissionFactors ef ON al.FactorID = ef.FactorID
            JOIN Category c ON ef.CategoryID = c.CategoryID
            WHERE al.UserID = %s
              AND al.deleted = 1
              AND al.deleted_at >= NOW() - INTERVAL 30 DAY
            ORDER BY al.deleted_at DESC
        """, (session["user_id"],))
    except RuntimeError:
        entries = []

    return render_template("recently_deleted.html", entries=entries)


# undoes a soft-delete
@app.route("/restore_entry/<int:entry_id>", methods=["POST"])
@login_required
def restore_entry(entry_id):
    try:
        execute(
            "UPDATE ActivityLog SET deleted = 0, deleted_at = NULL WHERE LogID = %s AND UserID = %s",
            (entry_id, session["user_id"]),
        )
    except RuntimeError:
        pass
    return redirect(url_for("recently_deleted"))


# selects tips based on user's highest-emission and most liked category
def get_personalised_tips(top_category, favourite_category):
    if top_category and favourite_category:
        return query_all("""
            SELECT t.TipID, t.TipMessage, c.CategoryName
            FROM Tips t
            LEFT JOIN Category c ON t.CategoryID = c.CategoryID
            WHERE t.CategoryID = %s OR t.CategoryID = %s OR t.CategoryID IS NULL
            ORDER BY RAND()
        """, (top_category["CategoryID"], favourite_category["CategoryID"]))
    elif top_category:
        return query_all("""
            SELECT t.TipID, t.TipMessage, c.CategoryName
            FROM Tips t
            LEFT JOIN Category c ON t.CategoryID = c.CategoryID
            WHERE t.CategoryID = %s OR t.CategoryID IS NULL
            ORDER BY RAND()
        """, (top_category["CategoryID"],))
    else:
        return query_all("""
            SELECT t.TipID, t.TipMessage, c.CategoryName
            FROM Tips t
            LEFT JOIN Category c ON t.CategoryID = c.CategoryID
            ORDER BY RAND()
        """)


# shows personalised tips
@app.route("/tips")
@login_required
def tips():
    user_id = session["user_id"]

    try:
        top_category = query_one("""
            SELECT c.CategoryName, c.CategoryID, ROUND(SUM(al.TotalEmissions), 3) AS Total
            FROM ActivityLog al
            JOIN EmissionFactors ef ON al.FactorID = ef.FactorID
            JOIN Category c ON ef.CategoryID = c.CategoryID
            WHERE al.UserID = %s AND al.deleted = 0
            GROUP BY c.CategoryID, c.CategoryName
            ORDER BY Total DESC
            LIMIT 1
        """, (user_id,))

        favourite_category = query_one("""
            SELECT t.CategoryID, COUNT(*) AS Likes
            FROM TipFeedback tf
            JOIN Tips t ON tf.TipID = t.TipID
            WHERE tf.UserID = %s AND tf.Rating = 'positive' AND t.CategoryID IS NOT NULL
            GROUP BY t.CategoryID
            ORDER BY Likes DESC
            LIMIT 1
        """, (user_id,))

        tips_list = get_personalised_tips(top_category, favourite_category)

    except RuntimeError:
        tips_list = []
        top_category = None

    return render_template("tips.html", tips=tips_list, top_category=top_category)


# inserts/updates tip rating
def save_tip_rating(user_id, tip_id, rating):
    existing = query_one("""
        SELECT FeedbackID
        FROM TipFeedback
        WHERE UserID = %s AND TipID = %s
    """, (user_id, tip_id))

    if existing:
        execute("""
            UPDATE TipFeedback
            SET Rating = %s
            WHERE UserID = %s AND TipID = %s
        """, (rating, user_id, tip_id))
    else:
        execute("""
            INSERT INTO TipFeedback (UserID, TipID, Rating)
            VALUES (%s, %s, %s)
        """, (user_id, tip_id, rating))


# handles tip rating submission
@app.route("/rate_tip", methods=["POST"])
@login_required
def rate_tip():
    user_id = session["user_id"]
    tip_id = request.form.get("tip_id")
    rating = request.form.get("rating")

    if not tip_id or rating not in ("positive", "negative"):
        return redirect(url_for("tips"))

    try:
        save_tip_rating(user_id, tip_id, rating)
    except RuntimeError:
        pass

    return redirect(url_for("tips"))


# ranks all users by their total emissions
@app.route("/leaderboard")
@login_required
def leaderboard():
    try:
        rankings = query_all("""
            SELECT u.Username,
                   ROUND(SUM(al.TotalEmissions), 3) AS TotalEmissions,
                   RANK() OVER (ORDER BY SUM(al.TotalEmissions) ASC) AS RankPosition
            FROM ActivityLog al
            JOIN Users u ON al.UserID = u.UserID
            WHERE al.deleted = 0
            GROUP BY al.UserID, u.Username
            ORDER BY RankPosition ASC
        """)
    except RuntimeError:
        rankings = []

    return render_template("leaderboard.html",
                           rankings=rankings,
                           current_username=session.get("username"))


# stores password reset token in database
def create_reset_token(user_id):
    token_obj = PasswordResetToken(user_id)
    token_obj.save()
    return token_obj.token


# sends password reset email
def send_reset_email(email, reset_url):
    reset_email = MIMEText(
        f"Hello,\n\n"
        f"We received a request to reset the password for your Carbon Footprint Tracker account.\n\n"
        f"Click the link below to set a new password. This link expires in 1 hour.\n\n"
        f"{reset_url}\n\n"
        f"If you did not request this, you can safely ignore this email.\n"
    )
    reset_email["Subject"] = "Password Reset: Carbon Footprint Tracker"
    reset_email["From"] = GMAIL_USER
    reset_email["To"] = email
    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(GMAIL_USER, GMAIL_PASSWORD)
        server.sendmail(GMAIL_USER, email, reset_email.as_string())


# handles forgot password requests
@app.route("/forgot_account", methods=["GET", "POST"])
def forgot_account():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()

        try:
            user = query_one("SELECT UserID FROM Users WHERE Email = %s", (email,))
        except RuntimeError:
            return render_template("forgot_account.html", error="Database error. Please try again.")

        # always shows same message whether or not email exists
        if user:
            try:
                token = create_reset_token(user["UserID"])
            except RuntimeError:
                return render_template("forgot_account.html", error="Could not generate reset link. Please try again.")

            reset_url = request.host_url.rstrip("/") + url_for("reset_password", token=token)

            try:
                send_reset_email(email, reset_url)
            except Exception:
                return render_template("forgot_account.html", error="Could not send email. Please check your email settings.")

        return render_template(
            "forgot_account.html",
            success="If that email is registered, a reset link has been sent. Check your inbox."
        )

    return render_template("forgot_account.html")


# validates password reset token
def get_valid_token(token):
    return query_one("""
        SELECT TokenID, UserID FROM PasswordResetTokens
        WHERE Token = %s AND Used = 0 AND ExpiresAt > NOW()
    """, (token,))


# updates the user's password
def apply_password_reset(user_id, token_id, new_password):
    new_hash = generate_password_hash(new_password)
    execute("UPDATE Users SET Password = %s WHERE UserID = %s",
            (new_hash, user_id))
    execute("UPDATE PasswordResetTokens SET Used = 1 WHERE TokenID = %s",
            (token_id,))


# validates new password
def validate_password_form(password, confirm):
    if password != confirm:
        return "Passwords do not match."
    if len(password) < 8:
        return "Password must be at least 8 characters."
    return None


# handles password reset
@app.route("/reset_password/<token>", methods=["GET", "POST"])
def reset_password(token):
    try:
        record = get_valid_token(token)
    except RuntimeError:
        return render_template("reset_password.html", invalid=True)

    if not record:
        return render_template("reset_password.html", invalid=True)

    if request.method == "POST":
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        error = validate_password_form(password, confirm)
        if error:
            return render_template("reset_password.html", error=error)

        try:
            apply_password_reset(record["UserID"], record["TokenID"], password)
        except RuntimeError:
            return render_template("reset_password.html", error="Could not update password. Please try again.")

        return redirect(url_for("login"))

    return render_template("reset_password.html")


if __name__ == "__main__":
    app.run(debug=True)