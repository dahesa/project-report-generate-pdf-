from flask import Flask, render_template, request, redirect, url_for, send_file, abort, flash
import sqlite3
import json
import os
from datetime import datetime, timedelta
from io import BytesIO
from werkzeug.utils import secure_filename
import locale
from flask import send_from_directory
import re

try:
    from weasyprint import HTML
except Exception:
    HTML = None

app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = "super-secret-key"  # ganti dengan random string aman

# Upload config
UPLOAD_FOLDER = os.path.join(app.static_folder, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

# Database files
DB_NAME = os.path.join(os.path.dirname(__file__), "pentest_reports.db")
MONITORING_DB = os.path.join(os.path.dirname(__file__), "monitoring.db")

# ---------------- DB helpers ----------------
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def get_monitoring_connection():
    conn = sqlite3.connect(MONITORING_DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    # DB pentest_reports
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            target_url TEXT NOT NULL,
            created_at TEXT NOT NULL,
            notes TEXT,
            reporter_name TEXT,
            findings_json TEXT
        )
    """)
    conn.commit()
    conn.close()

def init_monitoring_db():
   
    conn = sqlite3.connect(MONITORING_DB)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS monitoring (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            status_photos TEXT,
            status_desc TEXT,
            gsc_photos TEXT,
            gsc_desc TEXT
        )
    """)
    conn.commit()
    conn.close()


init_db()
init_monitoring_db()

# ---------------- Utilities ----------------
def allowed_file(filename: str) -> bool:
    if not filename:
        return False
    return filename.rsplit(".", 1)[-1].lower() in ALLOWED_EXTENSIONS

def severity_color(severity: str) -> str:
    s = (severity or "").lower().strip()
    mapping = {
        "critical": "#d32f2f",
        "p1": "#d32f2f",
        "high": "#f57c00",
        "p2": "#f57c00",
        "medium": "#fbc02d",
        "p3": "#fbc02d",
        "low": "#388e3c",
        "p4": "#388e3c",
        "info": "#1976d2",
        "p5": "#1976d2",
    }
    return mapping.get(s, "#6b7280")

def safe_parse_findings(raw: str):
    try:
        data = json.loads(raw or "[]")
        return data if isinstance(data, list) else []
    except Exception:
        return []

def unique_filename(original_name: str) -> str:
    base = secure_filename(original_name)
    stamp = int(datetime.utcnow().timestamp() * 1000)
    return f"{stamp}_{base}"

def group_by_week(reports):
    groups = {}
    for r in reports:
        created = r.get("created_at") or ""
        try:
            dt = datetime.fromisoformat(created)
        except Exception:
            dt = datetime.utcnow()
        monday = (dt - timedelta(days=dt.weekday())).date()
        sunday = monday + timedelta(days=6)
        label = f"Week {monday.isoformat()} → {sunday.isoformat()}"
        groups.setdefault(label, []).append(r)
    return groups

# ---------------- Routes ----------------
@app.route("/")
def index():
    return render_template("layout.html") 

# ---------------- Report Routes ----------------
@app.route("/reports")
def dashboard_reports():
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
    conn.close()

    reports = []
    for r in rows:
        findings = safe_parse_findings(r["findings_json"])
        for f in findings:
            f["color"] = severity_color(f.get("severity", ""))
            f["evidence_urls"] = [url_for("static", filename=f"uploads/{img}") for img in f.get("evidence", [])] if f.get("evidence") else []
        reports.append(dict(r) | {"findings": findings})

    groups = group_by_week(reports)
    return render_template("dashboard.html", groups=groups)

@app.route("/delete/<int:report_id>")
def delete_report(report_id):
    conn = get_db_connection()
    conn.execute("DELETE FROM reports WHERE id=?", (report_id,))
    conn.commit()
    conn.close()
    flash("Report deleted successfully.", "success")
    return redirect(url_for("dashboard_reports"))

@app.route("/new", methods=["GET", "POST"])
def new_report():
    if request.method == "POST":
        title = request.form.get("title") or "Untitled Report"
        target_url = request.form.get("target_url") or ""
        
        notes = request.form.get("notes") or ""
        reporter_name = request.form.get("reporter_name") or "Unknown Reporter"

        findings = []
        dyn_idxs = {int(k.split("_")[-1]) for k in request.form.keys() if k.startswith("finding_type_")}
        for idx in sorted(dyn_idxs):
            ftype = request.form.get(f"finding_type_{idx}", "").strip()
            severity = request.form.get(f"finding_severity_{idx}", "").strip()
            path = request.form.get(f"finding_path_{idx}", "").strip()
            
            desc = request.form.get(f"finding_desc_{idx}", "")

            evidence_files = request.files.getlist(f"finding_evidence_{idx}[]")
            evidence_names = []
            for file in evidence_files:
                if file and allowed_file(file.filename):
                    saved = unique_filename(file.filename)
                    file.save(os.path.join(app.config["UPLOAD_FOLDER"], saved))
                    evidence_names.append(saved)

            if ftype or desc or path or evidence_names:
                findings.append({
                    "type": ftype or "Finding",
                    "severity": severity or "Info",
                    "path": path or "",

                    "description": desc.replace("\n", "<br>"),
                    "evidence": evidence_names,
                })

        if not findings:
            findings = [{"type": "General", "severity": "Info", "path": "", "description": "No findings", "evidence": []}]

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO reports (title, target_url, notes, findings_json, reporter_name, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            title,
            target_url,
            notes.replace("\n", "<br>"),  
            json.dumps(findings, ensure_ascii=False),
            reporter_name,
            datetime.utcnow().isoformat()
        ))
        conn.commit()
        rid = cur.lastrowid
        conn.close()

        return redirect(url_for("view_report", report_id=rid))

    return render_template("new_report.html")

@app.route("/report/<int:report_id>/edit", methods=["GET", "POST"])
def edit_report(report_id):
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()

    if not row:
        flash("Report not found.", "error")
        return redirect(url_for("dashboard_reports"))

    if request.method == "POST":
        target_url = request.form.get("target_url") or ""
        notes = request.form.get("notes") or ""
        reporter_name = request.form.get("reporter_name") or ""

        findings = []
        dyn_idxs = {int(k.split("_")[-1]) for k in request.form.keys() if k.startswith("finding_type_")}
        for idx in sorted(dyn_idxs):
            ftype = request.form.get(f"finding_type_{idx}", "")
            severity = request.form.get(f"finding_severity_{idx}", "")
            path = request.form.get(f"finding_path_{idx}", "")
            desc = request.form.get(f"finding_desc_{idx}", "")

            findings.append({
                "type": ftype,
                "severity": severity,
                "path": path,
                "description": desc.replace("\n", "<br>")
            })

        conn.execute("""
            UPDATE reports
            SET target_url = ?, notes = ?, reporter_name = ?, findings_json = ?
            WHERE id = ?
        """, (target_url, notes.replace("\n", "<br>"), reporter_name, json.dumps(findings, ensure_ascii=False), report_id))
        conn.commit()
        conn.close()
        flash("Report updated successfully!", "success")
        return redirect(url_for("view_report", report_id=report_id))

    # GET — load report for edit
    findings = safe_parse_findings(row["findings_json"])
    report = dict(row)
    report["findings"] = findings
    return render_template("new_report.html", report=report)

@app.route("/report/<int:report_id>")
def view_report(report_id):
    conn = get_db_connection()
    r = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()
    if not r:
        abort(404)

    findings = safe_parse_findings(r["findings_json"])
    for f in findings:
        f["color"] = severity_color(f.get("severity", ""))
        f["evidence_urls"] = [url_for("static", filename=f"uploads/{img}") for img in f.get("evidence", [])]
        
        f["description"] = f.get("description", "").replace("\n", "<br>")

    report = dict(r)
    report["notes"] = (report.get("notes") or "").replace("\n", "<br>")
    report["findings"] = findings

    return render_template("view_report.html", report=report)


@app.route("/report/<int:report_id>/pdf")
def report_pdf(report_id):
    conn = get_db_connection()
    r = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()
    if not r:
        abort(404)

    findings = safe_parse_findings(r["findings_json"])
    for f in findings:
        f["color"] = severity_color(f.get("severity", ""))
        f["evidence_urls"] = [url_for("static", filename=f"uploads/{img}", _external=True) for img in f.get("evidence", [])]
        f["description"] = f.get("description", "").replace("\n", "<br>")

    report = dict(r)
    report["notes"] = (report.get("notes") or "").replace("\n", "<br>")
    report["findings"] = findings

   
    if isinstance(report["created_at"], str):
        try:
            report["created_at"] = datetime.fromisoformat(report["created_at"])
        except:
            try:
                report["created_at"] = datetime.strptime(report["created_at"], "%Y-%m-%d %H:%M:%S")
            except:
                report["created_at"] = datetime.now()

    
    report["created_at_str"] = report["created_at"].strftime("%d %B %Y")

    html = render_template("pdf_template.html", report=report)

    if HTML is None:
        return "<h3>PDF generation not available</h3>", 503

    base_path = os.path.dirname(__file__)
    pdf_bytes = HTML(string=html, base_url=base_path).write_pdf()

    return send_file(
        BytesIO(pdf_bytes),
        download_name=f"report_{report_id}.pdf",
        as_attachment=True,
        mimetype="application/pdf"
    )
# ---------------- Monitoring Routes ----------------
@app.route("/monitoring")
def monitoring_dashboard():
    conn = get_monitoring_connection()
    rows = conn.execute("SELECT * FROM monitoring ORDER BY created_at DESC").fetchall()
    conn.close()

    try:
        locale.setlocale(locale.LC_TIME, "id_ID.UTF-8")
    except locale.Error:
        locale.setlocale(locale.LC_TIME, "")

    monitorings = []
    for r in rows:
        status_photos = json.loads(r["status_photos"] or "[]")
        gsc_photos = json.loads(r["gsc_photos"] or "[]")

        try:
            dt = datetime.fromisoformat(r["created_at"])
        except ValueError:
            dt = datetime.strptime(r["created_at"], "%Y-%m-%d %H:%M:%S")

        formatted_date = dt.strftime("%d %B %Y")

        monitorings.append({
            "id": r["id"],
            "created_at": formatted_date,
            "status_photos": status_photos,
            "status_desc": r["status_desc"],
            "gsc_photos": gsc_photos,
            "gsc_desc": r["gsc_desc"]
        })

    return render_template("monitoring.html", monitorings=monitorings)

@app.route("/monitoring/<int:monitoring_id>/edit", methods=["GET", "POST"])
def edit_monitoring(monitoring_id):
    conn = get_monitoring_connection()
    row = conn.execute("SELECT * FROM monitoring WHERE id = ?", (monitoring_id,)).fetchone()
    conn.close()

    if not row:
        flash("Monitoring tidak ditemukan!", "error")
        return redirect(url_for("monitoring_dashboard"))

    if request.method == "POST":
        desc1 = request.form.get("desc1", "")
        desc2 = request.form.get("desc2", "")

        # bisa tambahkan update foto jika perlu

        conn = get_monitoring_connection()
        conn.execute("""
            UPDATE monitoring
            SET status_desc = ?, gsc_desc = ?
            WHERE id = ?
        """, (desc1, desc2, monitoring_id))
        conn.commit()
        conn.close()

        flash(f"Monitoring {monitoring_id} berhasil diperbarui!", "success")
        return redirect(url_for("monitoring_dashboard"))

    # Load data lama dari DB
    monitoring = {
        "id": row["id"],
        "desc1": row["status_desc"] or "",
        "desc2": row["gsc_desc"] or "",
        "doc_status": json.loads(row["status_photos"] or "[]"),
        "doc_google": json.loads(row["gsc_photos"] or "[]")
    }

    return render_template("new_monitoring.html", monitoring=monitoring)


@app.route("/monitoring/<int:monitoring_id>")
def view_monitoring(monitoring_id):
    conn = get_monitoring_connection()
    row = conn.execute("SELECT * FROM monitoring WHERE id = ?", (monitoring_id,)).fetchone()
    conn.close()

    if not row:
        abort(404)

    
    def clean_html(text):
        if not text:
            return ""
        
        text = re.sub(r'<[^>]+>', '', text)
       
        text = re.sub(r'&[^;\s]+;', '', text)
        
        return text.strip()

   
    try:
        dt = datetime.fromisoformat(row["created_at"])
        formatted_date = dt.strftime("%d %B %Y")
    except Exception:
        formatted_date = row["created_at"]

    status_photos = json.loads(row["status_photos"] or "[]")
    gsc_photos = json.loads(row["gsc_photos"] or "[]")

    monitoring = {
        "id": row["id"],
        "created_at": formatted_date,
        "status_photos": status_photos,
        "status_desc": clean_html(row["status_desc"]),
        "gsc_photos": gsc_photos,
        "gsc_desc": clean_html(row["gsc_desc"])
    }

    return render_template("monitoring_view.html", monitoring=monitoring)




@app.route("/monitoring/new", methods=["GET", "POST"], endpoint="new_monitoring")
def save_monitoring():
    if request.method == "POST":
        doc_status_files = request.files.getlist("doc_status[]")
        doc_google_files = request.files.getlist("doc_google[]")
        desc1 = request.form.get("desc1", "")
        desc2 = request.form.get("desc2", "")

        saved_files1 = []
        for f in doc_status_files:
            if f and allowed_file(f.filename):
                fname = unique_filename(f.filename)
                f.save(os.path.join(app.config["UPLOAD_FOLDER"], fname))
                saved_files1.append(fname)

        saved_files2 = []
        for f in doc_google_files:
            if f and allowed_file(f.filename):
                fname = unique_filename(f.filename)
                f.save(os.path.join(app.config["UPLOAD_FOLDER"], fname))
                saved_files2.append(fname)

        conn = get_monitoring_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO monitoring (status_photos, status_desc, gsc_photos, gsc_desc, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            json.dumps(saved_files1, ensure_ascii=False),
            desc1,
            json.dumps(saved_files2, ensure_ascii=False),
            desc2,
            datetime.utcnow().isoformat()
        ))
        conn.commit()
        conn.close()

        flash("Monitoring berhasil disimpan!", "success")
        return redirect(url_for("monitoring_dashboard"))

    return render_template("new_monitoring.html")


@app.route("/monitoring/<int:monitoring_id>/delete")
def delete_monitoring(monitoring_id):
    conn = get_monitoring_connection()
    conn.execute("DELETE FROM monitoring WHERE id=?", (monitoring_id,))
    conn.commit()
    conn.close()
    flash("Monitoring berhasil dihapus!", "success")
    return redirect(url_for("monitoring_dashboard"))


@app.route("/monitoring/<int:monitoring_id>/pdf")
def monitoring_pdf(monitoring_id):
    conn = get_monitoring_connection()
    r = conn.execute("SELECT * FROM monitoring WHERE id = ?", (monitoring_id,)).fetchone()
    conn.close()

    if not r:
        abort(404)

    
    created_at_raw = r["created_at"]
    dt = None

    try:
        dt = datetime.fromisoformat(created_at_raw)
    except ValueError:
        try:
            dt = datetime.strptime(created_at_raw, "%Y-%m-%d %H:%M:%S")
        except ValueError:
          
            dt = datetime.utcnow()

    bulan = [
        "Januari", "Februari", "Maret", "April", "Mei", "Juni",
        "Juli", "Agustus", "September", "Oktober", "November", "Desember"
    ]
    formatted_date = f"{dt.day} {bulan[dt.month - 1]} {dt.year}"

    # --- Siapkan data untuk template ---
    def safe_photo_list(field):
        try:
            files = json.loads(field or "[]")
            return [url_for("static", filename=f"uploads/{f}", _external=True) for f in files]
        except Exception:
            return []

    monitoring = {
        "id": r["id"],
        "created_at": formatted_date,
        "status_photos": safe_photo_list(r["status_photos"]),
        "status_desc": r["status_desc"] or "",
        "gsc_photos": safe_photo_list(r["gsc_photos"]),
        "gsc_desc": r["gsc_desc"] or ""
    }

  
    html = render_template("pdf_monitoring.html", monitoring=monitoring)

   
    if HTML is None:
        return "<h3>PDF generation not available</h3>", 503

    base_path = os.path.dirname(__file__)


    pdf_bytes = HTML(string=html, base_url=base_path).write_pdf()

    return send_file(
        BytesIO(pdf_bytes),
        download_name=f"monitoring_{monitoring_id}.pdf",
        as_attachment=True,
        mimetype="application/pdf"
    )

import re, json
from datetime import datetime
from flask import abort, render_template, send_from_directory





@app.route('/kop.png')
def serve_kop():
    return send_from_directory(os.path.dirname(os.path.abspath(__file__)), 'kop.png')


# Run the app
if __name__ == "__main__":
    app.run(debug=True)
