import csv
import os
import sqlite3
from datetime import datetime

from flask import Flask, Response, render_template, request, redirect, url_for, session
from flask import send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Paragraph,
    Spacer
)

app = Flask(__name__)
app.secret_key = "riskassessment123"
DATABASE = "risk.db"
def init_db():
    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS assessments(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_name TEXT,
        asset_type TEXT,
        asset_owner TEXT,
        ip_address TEXT,
        operating_system TEXT,
        asset_value TEXT,
        confidentiality TEXT,
        criticality TEXT,
        business_impact TEXT,
        threat TEXT,
        vulnerability TEXT,
        severity TEXT,
        likelihood INTEGER,
        impact INTEGER,
        risk_score INTEGER,
        risk_level TEXT,
        recommendation TEXT,
        assessment_date TEXT
    )
    """)

    conn.commit()
    conn.close()


init_db()
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username == "admin" and password == "admin123":
            session["user"] = username
            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            error="Invalid Username or Password"
        )

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))
@app.route("/", methods=["GET", "POST"])
@app.route("/home", methods=["GET", "POST"])
def home():

    if "user" not in session:
        return redirect(url_for("login"))

    result = None

    if request.method == "POST":

        data = request.form

        score = int(data["likelihood"]) * int(data["impact"])

        weights = {
            "asset_value": {"Low":1,"Medium":2,"High":3,"Critical":4},
            "confidentiality": {"Low":1,"Medium":2,"High":3},
            "criticality": {"Low":1,"Medium":2,"High":3},
            "business_impact": {"Low":1,"Medium":2,"High":3},
            "severity": {"Low":1,"Medium":2,"High":3,"Critical":4}
        }

        risk_score = (
            score
            + weights["asset_value"][data["asset_value"]]
            + weights["confidentiality"][data["confidentiality"]]
            + weights["criticality"][data["criticality"]]
            + weights["business_impact"][data["business_impact"]]
            + weights["severity"][data["severity"]]
        )

        if risk_score <= 10:
            risk_level = "Low"
        elif risk_score <= 15:
            risk_level = "Medium"
        elif risk_score <= 20:
            risk_level = "High"
        else:
            risk_level = "Critical"

        if data["threat"] == "SQL Injection":
            recommendation = "Use Prepared Statements, Input Validation and WAF."
        elif data["threat"] == "Malware":
            recommendation = "Install Antivirus, Patch Systems and Monitor Endpoints."
        elif data["threat"] == "Ransomware":
            recommendation = "Maintain Offline Backups and Enable MFA."
        elif data["threat"] == "Phishing":
            recommendation = "Enable MFA, Email Filtering and User Awareness."
        else:
            recommendation = "Follow ISO 27001, NIST CSF and CIS Controls."

        assessment_date = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

        conn = sqlite3.connect(DATABASE)
        cur = conn.cursor()

        cur.execute("""
        INSERT INTO assessments(
        asset_name,
        asset_type,
        asset_owner,
        ip_address,
        operating_system,
        asset_value,
        confidentiality,
        criticality,
        business_impact,
        threat,
        vulnerability,
        severity,
        likelihood,
        impact,
        risk_score,
        risk_level,
        recommendation,
        assessment_date
        )
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,(
            data["asset_name"],
            data["asset_type"],
            data["asset_owner"],
            data["ip_address"],
            data["operating_system"],
            data["asset_value"],
            data["confidentiality"],
            data["criticality"],
            data["business_impact"],
            data["threat"],
            data["vulnerability"],
            data["severity"],
            int(data["likelihood"]),
            int(data["impact"]),
            risk_score,
            risk_level,
            recommendation,
            assessment_date
        ))

        conn.commit()
        conn.close()

        result = dict(data)
        result.update({
            "risk_score": risk_score,
            "risk_level": risk_level,
            "recommendation": recommendation,
            "assessment_date": assessment_date
        })

    return render_template("index.html", result=result)
@app.route("/dashboard")
def dashboard():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    total = cur.execute(
        "SELECT COUNT(*) FROM assessments"
    ).fetchone()[0]

    critical = cur.execute(
        "SELECT COUNT(*) FROM assessments WHERE risk_level='Critical'"
    ).fetchone()[0]

    high = cur.execute(
        "SELECT COUNT(*) FROM assessments WHERE risk_level='High'"
    ).fetchone()[0]

    medium = cur.execute(
        "SELECT COUNT(*) FROM assessments WHERE risk_level='Medium'"
    ).fetchone()[0]

    low = cur.execute(
        "SELECT COUNT(*) FROM assessments WHERE risk_level='Low'"
    ).fetchone()[0]
    recent = cur.execute("""
    SELECT asset_name, threat, risk_level, assessment_date
    FROM assessments
    ORDER BY id DESC
    LIMIT 5
""").fetchall()

    avg_score = cur.execute(
        "SELECT AVG(risk_score) FROM assessments"
    ).fetchone()[0]

    conn.close()

    return render_template(
    "dashboard.html",
    total=total,
    critical=critical,
    high=high,
    medium=medium,
    low=low,
    avg_score=round(avg_score or 0, 2),
    recent=recent
)


@app.route("/history")
def history():

    if "user" not in session:
        return redirect(url_for("login"))

    search = request.args.get("search", "")
    risk_level = request.args.get("risk_level", "")

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    query = "SELECT * FROM assessments WHERE 1=1"
    params = []

    if search:
        query += " AND (asset_name LIKE ? OR threat LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])

    if risk_level:
        query += " AND risk_level=?"
        params.append(risk_level)

    query += " ORDER BY id DESC"

    data = cur.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "history.html",
        data=data,
        search=search,
        risk_level=risk_level
    )
@app.route("/delete/<int:id>")
def delete(id):

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    cur.execute("DELETE FROM assessments WHERE id=?", (id,))

    conn.commit()
    conn.close()

    return redirect(url_for("history"))


@app.route("/edit/<int:id>", methods=["GET", "POST"])
def edit(id):

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    if request.method == "POST":

        cur.execute("""
        UPDATE assessments
        SET asset_name=?,
            asset_owner=?,
            threat=?,
            vulnerability=?
        WHERE id=?
        """, (
            request.form["asset_name"],
            request.form["asset_owner"],
            request.form["threat"],
            request.form["vulnerability"],
            id
        ))

        conn.commit()
        conn.close()

        return redirect(url_for("history"))

    data = cur.execute(
        "SELECT * FROM assessments WHERE id=?",
        (id,)
    ).fetchone()

    conn.close()

    return render_template("edit.html", data=data)


@app.route("/export_csv")
def export_csv():

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    rows = cur.execute(
        "SELECT * FROM assessments"
    ).fetchall()

    conn.close()

    def generate():
        yield "ID,Asset,Type,Owner,IP,OS,Value,Confidentiality,Criticality,BusinessImpact,Threat,Vulnerability,Severity,Likelihood,Impact,RiskScore,RiskLevel,Recommendation,Date\n"

        for row in rows:
            yield ",".join(str(i) for i in row) + "\n"

    return Response(
        generate(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
            "attachment; filename=Risk_Assessment.csv"
        }
    )


@app.route("/report/<int:id>")
def report(id):

    if "user" not in session:
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)
    cur = conn.cursor()

    row = cur.execute(
        "SELECT * FROM assessments WHERE id=?",
        (id,)
    ).fetchone()

    conn.close()


    if not row:
        return "Assessment not found!"

    if not os.path.exists("reports"):
        os.makedirs("reports")

    pdf_path = os.path.join(
        "reports",
        f"Risk_Assessment_{row[0]}.pdf"
    )

    doc = SimpleDocTemplate(pdf_path, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(
        Paragraph("<b><font size=18>AI-Powered Risk Assessment Report</font></b>", styles["Title"])
    )
    elements.append(Spacer(1, 20))

    data = [
        ["Field", "Value"],
        ["Assessment ID", row[0]],
        ["Asset Name", row[1]],
        ["Asset Type", row[2]],
        ["Asset Owner", row[3]],
        ["IP Address", row[4]],
        ["Operating System", row[5]],
        ["Asset Value", row[6]],
        ["Confidentiality", row[7]],
        ["Criticality", row[8]],
        ["Business Impact", row[9]],
        ["Threat", row[10]],
        ["Vulnerability", row[11]],
        ["Severity", row[12]],
        ["Likelihood", row[13]],
        ["Impact", row[14]],
        ["Risk Score", row[15]],
        ["Risk Level", row[16]],
        ["Recommendation", row[17]],
        ["Assessment Date", row[18]]
    ]

    table = Table(data, colWidths=[170, 300])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.darkblue),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 1, colors.black),
        ("BACKGROUND", (0,1), (-1,-1), colors.beige),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("BOTTOMPADDING", (0,0), (-1,0), 10),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
    ]))

    elements.append(table)
    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "<b>Generated by AI-Powered Risk Assessment Tool</b>",
            styles["Normal"]
        )
    )

    doc.build(elements)

    return send_file(pdf_path, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)