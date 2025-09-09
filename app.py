# app.py
from flask import Flask, render_template, request, redirect, url_for, send_file, abort
import sqlite3
import json
import os
from datetime import datetime, timedelta
from io import BytesIO
from werkzeug.utils import secure_filename

# Optional: WeasyPrint (PDF). Jika tidak ada, fallback ke pesan HTML
try:
    from weasyprint import HTML
except Exception:
    HTML = None

# Flask app
app = Flask(__name__, static_folder="static", template_folder="templates")

# Upload folder (static/uploads/)
UPLOAD_FOLDER = os.path.join(app.static_folder, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# Limits & allowed extensions
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB max upload
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


def allowed_file(filename: str) -> bool:
    if not filename:
        return False
    ext = filename.rsplit(".", 1)[-1].lower()
    return ext in ALLOWED_EXTENSIONS


# Database file
DB_NAME = os.path.join(os.path.dirname(__file__), "pentest_reports.db")


# ---------------- DB helpers ----------------
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create DB schema if not exists"""
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        target_url TEXT,
        notes TEXT,
        findings_json TEXT,
        created_at TEXT NOT NULL
    )
    """
    )
    conn.commit()
    conn.close()


# Jalankan saat start
init_db()


# ---------------- Utilities ----------------
def severity_color(severity: str) -> str:
    """Map severity/P-level ke warna (hex)"""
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
    return mapping.get(s, "#6b7280")  # default abu-abu


def safe_parse_findings(raw: str):
    """Parse findings_json safely, always return list"""
    try:
        data = json.loads(raw or "[]")
        if not isinstance(data, list):
            return []
        return data
    except Exception:
        return []


def unique_filename(original_name: str) -> str:
    """Return a secure, timestamped filename to avoid collisions"""
    base = secure_filename(original_name)
    stamp = int(datetime.utcnow().timestamp() * 1000)
    return f"{stamp}_{base}"


def group_by_week(reports):
    """Group laporan per minggu"""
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
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
    conn.close()

    reports = []
    for r in rows:
        findings = safe_parse_findings(r["findings_json"])

        # assign warna (untuk convenience di template)
        for f in findings:
            f["color"] = severity_color(f.get("severity", ""))
            if f.get("evidence"):
                f["evidence_url"] = url_for("static", filename=f"uploads/{f['evidence']}")
            else:
                f["evidence_url"] = None

        reports.append(
            {
                "id": r["id"],
                "title": r["title"],
                "target_url": r["target_url"],
                "notes": r["notes"],
                "created_at": r["created_at"],
                "findings": findings,
            }
        )

    groups = group_by_week(reports)
    return render_template("dashboard.html", groups=groups)


@app.route("/new", methods=["GET", "POST"])
def new_report():
    if request.method == "POST":
        title = request.form.get("title") or request.form.get("target") or "Untitled Report"
        target_url = request.form.get("target_url") or request.form.get("target") or ""
        notes = request.form.get("notes") or ""

        findings = []
        form_keys = list(request.form.keys())
        dyn_idxs = set()

        # detect dynamic indexed inputs like finding_type_0, finding_type_1 ...
        for k in form_keys:
            if k.startswith("finding_type_"):
                try:
                    idx = int(k.split("_")[-1])
                    dyn_idxs.add(idx)
                except Exception:
                    pass

        # handle uploaded files from request.files
        files = request.files

        if dyn_idxs:
            for idx in sorted(dyn_idxs):
                ftype = request.form.get(f"finding_type_{idx}", "").strip()
                severity = request.form.get(f"finding_severity_{idx}", "").strip()
                path = request.form.get(f"finding_path_{idx}", "").strip()
                desc = (
                    request.form.get(f"finding_desc_{idx}", "")
                    or request.form.get(f"finding_description_{idx}", "")
                    or request.form.get("finding_description", "")
                ).strip()

                # Evidence file (optional)
                evidence_name = ""
                evidence_file = files.get(f"finding_evidence_{idx}")
                if evidence_file and evidence_file.filename:
                    if allowed_file(evidence_file.filename):
                        saved = unique_filename(evidence_file.filename)
                        saved_path = os.path.join(app.config["UPLOAD_FOLDER"], saved)
                        evidence_file.save(saved_path)
                        evidence_name = saved

                if ftype or desc or path or evidence_name:
                    normalized_sev = severity or "Info"
                    findings.append(
                        {
                            "type": ftype or "Finding",
                            "severity": normalized_sev,
                            "path": path or "",
                            "description": desc or "",
                            "evidence": evidence_name,
                        }
                    )
        else:
            raw = request.form.get("findings", "").strip()
            single_evidence = files.get("finding_evidence_0")
            evidence_name = ""
            if single_evidence and single_evidence.filename and allowed_file(single_evidence.filename):
                saved = unique_filename(single_evidence.filename)
                single_evidence.save(os.path.join(app.config["UPLOAD_FOLDER"], saved))
                evidence_name = saved

            if raw:
                findings.append(
                    {
                        "type": "General",
                        "severity": request.form.get("severity", "Info"),
                        "path": request.form.get("path", ""),
                        "description": raw,
                        "evidence": evidence_name,
                    }
                )

        if not findings:
            findings = [
                {
                    "type": "General",
                    "severity": "Info",
                    "path": "",
                    "description": "No findings",
                    "evidence": "",
                }
            ]

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO reports (title, target_url, notes, findings_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                title,
                target_url,
                notes,
                json.dumps(findings, ensure_ascii=False),
                datetime.utcnow().isoformat(),
            ),
        )
        conn.commit()
        rid = cur.lastrowid
        conn.close()
        return redirect(url_for("view_report", report_id=rid))

    return render_template("new_report.html")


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
        if f.get("evidence"):
            f["evidence_url"] = url_for("static", filename=f"uploads/{f['evidence']}")
        else:
            f["evidence_url"] = None

    report = {
        "id": r["id"],
        "title": r["title"],
        "target_url": r["target_url"],
        "notes": r["notes"],
        "created_at": r["created_at"],
        "findings": findings,
    }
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
        if f.get("evidence"):
            f["evidence_url"] = url_for("static", filename=f"uploads/{f['evidence']}", _external=True)
        else:
            f["evidence_url"] = None

    report = {
        "id": r["id"],
        "title": r["title"],
        "target_url": r["target_url"],
        "notes": r["notes"],
        "created_at": r["created_at"],
        "findings": findings,
    }

    html = render_template("pdf_template.html", report=report)

    if HTML is None:
        return (
            "<h3>PDF generation not available</h3>"
            "<p>Install WeasyPrint & GTK runtime (cairo/pango) untuk fitur PDF.</p>"
        ), 503

    pdf_bytes = HTML(string=html, base_url=request.url_root).write_pdf()
    return send_file(
        BytesIO(pdf_bytes),
        download_name=f"report_{report_id}.pdf",
        as_attachment=True,
        mimetype="application/pdf",
    )


# Run the app
if __name__ == "__main__":
    app.run(debug=True)
