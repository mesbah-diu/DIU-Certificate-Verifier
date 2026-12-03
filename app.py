import base64
import binascii
import io
import os
import re
import secrets
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape

import requests
from flask import (
    Flask, abort, flash, redirect, render_template, request,
    send_file, session, url_for
)
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    BaseDocTemplate, CondPageBreak, Frame, HRFlowable, Image, KeepTogether,
    PageTemplate, Paragraph, Spacer, Table, TableStyle
)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

API_URL = os.environ.get(
    "CERTIFICATE_API_URL",
    "https://apicertificateverify.diu.edu.bd/certificateVerify"
)
API_ORIGIN = os.environ.get(
    "CERTIFICATE_API_ORIGIN",
    "https://erp.daffodilvarsity.edu.bd"
)
API_TIMEOUT = float(os.environ.get("API_TIMEOUT_SECONDS", "15"))

MAX_SERIALS_PER_SUBMISSION = int(os.environ.get("MAX_SERIALS_PER_SUBMISSION", "100"))
MAX_RANGE_SPAN = int(os.environ.get("MAX_RANGE_SPAN", "100"))
VERIFY_WORKERS = max(1, min(int(os.environ.get("VERIFY_WORKERS", "5")), 10))
MAX_REQUESTS_PER_MINUTE = 10
SERIAL_PATTERN = re.compile(r"^[0-9]{1,20}$")

# Results are held temporarily in process memory only.
RESULTS = {}
RATE_BUCKETS = defaultdict(deque)

# Fields returned inside certificateVerifyInfo, in display order.
DETAIL_FIELDS = [
    ("personId", "Person ID"),
    ("docTypeId", "Document Type ID"),
    ("docType", "Document Type"),
    ("slNo", "Internal Serial"),
    ("fkDocType", "Foreign Document Type ID"),
    ("docSlno", "Certificate Serial Number"),
    ("studentId", "Student ID"),
    ("studentCode", "Student Code"),
    ("studentName", "Student Name"),
    ("programName", "Program"),
    ("batch", "Batch"),
    ("majorIn", "Major"),
    ("enrollmentSemester", "Enrollment Semester"),
    ("resultPublishedSemester", "Result Published Semester"),
    ("issueDate", "Issue Date"),
    ("requiredCredit", "Required Credits"),
    ("completedCredit", "Completed Credits"),
    ("cgpa", "CGPA"),
    ("createdBy", "Created By"),
    ("createdTime", "Created Time"),
    ("refComments", "Reference Comments"),
    ("published", "Published"),
]


def b64encode_filter(value):
    return base64.b64encode(value).decode("ascii") if value else ""


app.jinja_env.filters["b64encode"] = b64encode_filter


def get_csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


def validate_csrf():
    supplied = request.form.get("_csrf", "")
    expected = session.get("_csrf", "")
    if not expected or not secrets.compare_digest(supplied, expected):
        abort(400, "Invalid form token. Reload the page and try again.")


def apply_rate_limit():
    now = time.time()
    bucket = RATE_BUCKETS[request.remote_addr or "unknown"]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= MAX_REQUESTS_PER_MINUTE:
        abort(429, "Too many requests from this browser. Wait one minute and retry.")
    bucket.append(now)


def parse_serials(raw):
    # Accept individual serials and inclusive ranges such as 5000-5050.
    # Normalise dash variants and spaces around the dash before splitting.
    text = (raw or "").strip()
    if not text:
        raise ValueError("Enter at least one serial number or range.")
    if len(text) > 10000:
        raise ValueError(
            "The input is too long. Enter a smaller set of serial numbers or ranges."
        )

    normalised = re.sub(r"\s*[\u2013\u2014-]\s*", "-", text)
    tokens = [x for x in re.split(r"[,;\s]+", normalised) if x]
    if len(tokens) > MAX_SERIALS_PER_SUBMISSION:
        raise ValueError(
            f"Too many entries. A single submission may contain no more than "
            f"{MAX_SERIALS_PER_SUBMISSION} serial numbers."
        )

    serials = []
    for token in tokens:
        if "-" in token:
            parts = token.split("-")
            if len(parts) != 2 or not all(SERIAL_PATTERN.fullmatch(part) for part in parts):
                raise ValueError(
                    f"Invalid range '{token}'. Use the format start-end, for example 5000-5050."
                )
            start_text, end_text = parts
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(
                    f"Range '{token}' is reversed. The first number must be smaller than or equal to the second."
                )
            span = end - start + 1
            if span > MAX_RANGE_SPAN:
                raise ValueError(
                    f"Range '{token}' covers {span} serials. The maximum is {MAX_RANGE_SPAN} serials per range."
                )
            width = max(len(start_text), len(end_text))
            serials.extend(str(number).zfill(width) for number in range(start, end + 1))
            if len(serials) > MAX_SERIALS_PER_SUBMISSION:
                raise ValueError(
                    f"This submission expands to more than {MAX_SERIALS_PER_SUBMISSION} serials. "
                    f"Split it into smaller ranges."
                )
        else:
            if not SERIAL_PATTERN.fullmatch(token):
                raise ValueError(
                    "Only numeric serial numbers and ranges such as 5000-5050 are accepted."
                )
            serials.append(token)

    serials = list(dict.fromkeys(serials))
    if not serials:
        raise ValueError("Enter at least one serial number or range.")
    if len(serials) > MAX_SERIALS_PER_SUBMISSION:
        raise ValueError(
            f"This submission expands to {len(serials)} serials. "
            f"The maximum is {MAX_SERIALS_PER_SUBMISSION} per submission; split it into smaller ranges."
        )
    return serials


def message_is_valid(message):
    text = str(message or "").strip().lower()
    if not text:
        return False
    if "invalid" in text or "not valid" in text or "unverified" in text:
        return False
    return "valid" in text


def decode_photo(value):
    if not value:
        return None, None
    if not isinstance(value, str):
        raise ValueError("API returned an invalid photo field.")

    if value.startswith("data:"):
        header, separator, value = value.partition(",")
        if not separator or "base64" not in header.lower():
            raise ValueError("API returned an unsupported photo format.")

    try:
        image_bytes = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("API returned malformed Base64 photo data.")

    if len(image_bytes) > 8 * 1024 * 1024:
        raise ValueError("Returned photo exceeds the 8 MB safety limit.")

    if image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return image_bytes, "image/png"
    if image_bytes.startswith(b"\xff\xd8\xff"):
        return image_bytes, "image/jpeg"
    raise ValueError("Returned photo is not a supported PNG or JPEG image.")


def verify_one(serial):
    params = {
        "app": "certificateVerify",
        "docSerialNo": serial,
        "docTypeId": "1",
    }
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Origin": API_ORIGIN,
        "Referer": API_ORIGIN + "/",
        "User-Agent": "Manual-Certificate-Verifier/1.1",
    }

    response = requests.post(
        API_URL,
        params=params,
        headers=headers,
        json={},
        timeout=API_TIMEOUT,
    )
    response.raise_for_status()

    try:
        payload = response.json()
    except requests.exceptions.JSONDecodeError:
        raise ValueError("API response was not valid JSON.")

    if not isinstance(payload, dict):
        raise ValueError("Unexpected API response structure.")

    # API response supports both the earlier flat fields and the expanded
    # certificateVerifyInfo object shown in the supplied response sample.
    info = payload.get("certificateVerifyInfo")
    if not isinstance(info, dict):
        info = payload

    returned_serial = str(
        info.get("docSlno")
        or payload.get("docSerialNo")
        or ""
    )
    if returned_serial and returned_serial != serial:
        raise ValueError("Returned certificate serial does not match the submitted serial.")

    details = []
    for key, label in DETAIL_FIELDS:
        value = info.get(key)
        if value is not None and str(value).strip() != "":
            details.append({"key": key, "label": label, "value": str(value)})

    photo_value = payload.get("photo") or info.get("photo")
    photo_bytes, photo_mime = decode_photo(photo_value)
    message = str(
        payload.get("certificateVerifyMsg")
        or payload.get("docType")
        or "Verification response received"
    )

    return {
        "serial": returned_serial or serial,
        "message": message,
        "valid": message_is_valid(message),
        "doc_type": str(info.get("docType") or payload.get("docType") or "Not provided"),
        "details": details,
        "photo": photo_bytes,
        "photo_mime": photo_mime,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "status": "Record returned",
        "error": None,
    }


def verify_one_safe(serial):
    try:
        return verify_one(serial)
    except requests.exceptions.Timeout:
        return {
            "serial": serial, "status": "API request timed out",
            "error": "The API did not respond before the timeout.",
            "doc_type": None, "message": None, "details": [],
            "photo": None, "photo_mime": None, "checked_at": None,
        }
    except requests.exceptions.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "unknown"
        return {
            "serial": serial, "status": f"HTTP error ({code})",
            "error": "The API rejected or could not process this request.",
            "doc_type": None, "message": None, "details": [],
            "photo": None, "photo_mime": None, "checked_at": None,
        }
    except requests.exceptions.RequestException:
        return {
            "serial": serial, "status": "Connection error",
            "error": "Could not connect to the configured API.",
            "doc_type": None, "message": None, "details": [],
            "photo": None, "photo_mime": None, "checked_at": None,
        }
    except ValueError as exc:
        return {
            "serial": serial, "status": "Invalid API response",
            "error": str(exc), "doc_type": None, "message": None,
            "details": [], "photo": None, "photo_mime": None,
            "checked_at": None,
        }


def verify_many(serials):
    # Keep results in submission order while allowing a few lookups in flight.
    if len(serials) == 1 or VERIFY_WORKERS == 1:
        return [verify_one_safe(serial) for serial in serials]
    with ThreadPoolExecutor(max_workers=VERIFY_WORKERS) as pool:
        return list(pool.map(verify_one_safe, serials))


PDF_NAVY = colors.HexColor("#173b70")
PDF_ACCENT = colors.HexColor("#24518f")
PDF_TEXT = colors.HexColor("#172033")
PDF_MUTED = colors.HexColor("#5f6e84")
PDF_BORDER = colors.HexColor("#dbe3ee")
PDF_SURFACE = colors.HexColor("#f4f7fb")
PDF_SOFT = colors.HexColor("#e8eef7")
PDF_GREEN = colors.HexColor("#17683b")
PDF_GREEN_BG = colors.HexColor("#e8f5ee")
PDF_RED = colors.HexColor("#9b2922")
PDF_RED_BG = colors.HexColor("#fff0ef")


def _hex(color):
    return "#" + color.hexval()[2:]


def _pdf_text(value, limit=None):
    """Collapse whitespace, cap runaway values, and escape for a Paragraph."""
    text = " ".join(str(value if value is not None else "").split())
    if limit and len(text) > limit:
        text = text[:limit - 3].rstrip() + "..."
    return xml_escape(text)


class _ReportCanvas(canvas.Canvas):
    """Canvas that stamps the report header and page numbers on every page."""

    def __init__(self, *args, **kwargs):
        self._generated_label = kwargs.pop("generated_label", "")
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_frame(total)
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)

    def _draw_page_frame(self, total):
        width, height = A4
        self.saveState()

        self.setFillColor(PDF_NAVY)
        self.rect(0, height - 16 * mm, width, 16 * mm, stroke=0, fill=1)
        self.setFillColor(colors.white)
        self.setFont("Helvetica-Bold", 9.5)
        self.drawString(18 * mm, height - 10 * mm, "CERTIFICATE VERIFICATION REPORT")
        self.setFillColor(colors.HexColor("#c7d5e8"))
        self.setFont("Helvetica", 8)
        self.drawRightString(width - 18 * mm, height - 10 * mm, self._generated_label)

        self.setStrokeColor(PDF_BORDER)
        self.setLineWidth(0.6)
        self.line(18 * mm, 15 * mm, width - 18 * mm, 15 * mm)
        self.setFillColor(PDF_MUTED)
        self.setFont("Helvetica", 7.5)
        self.drawString(
            18 * mm, 10 * mm,
            "Confidential - contains personal information. Generated locally by the Certificate Verifier.",
        )
        self.drawRightString(width - 18 * mm, 10 * mm, f"Page {self._pageNumber} of {total}")
        self.restoreState()


def _pdf_styles():
    return {
        "eyebrow": ParagraphStyle(
            "eyebrow", fontName="Helvetica-Bold", fontSize=8, leading=10,
            textColor=PDF_ACCENT, spaceAfter=3,
        ),
        "title": ParagraphStyle(
            "title", fontName="Helvetica-Bold", fontSize=21, leading=25,
            textColor=PDF_NAVY, spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "subtitle", fontName="Helvetica", fontSize=9.5, leading=13.5,
            textColor=PDF_MUTED,
        ),
        "request_text": ParagraphStyle(
            "request_text", fontName="Helvetica", fontSize=8.5, leading=12,
            textColor=PDF_TEXT,
        ),
        "section": ParagraphStyle(
            "section", fontName="Helvetica-Bold", fontSize=12, leading=15,
            textColor=PDF_NAVY, spaceBefore=8, spaceAfter=5,
        ),
        "stat_value": ParagraphStyle(
            "stat_value", fontName="Helvetica-Bold", fontSize=16, leading=19,
            alignment=TA_CENTER,
        ),
        "stat_label": ParagraphStyle(
            "stat_label", fontName="Helvetica", fontSize=7.5, leading=9.5,
            textColor=PDF_MUTED, alignment=TA_CENTER,
        ),
        "record_title": ParagraphStyle(
            "record_title", fontName="Helvetica-Bold", fontSize=11.5, leading=14,
            textColor=colors.white,
        ),
        "badge": ParagraphStyle(
            "badge", fontName="Helvetica-Bold", fontSize=8, leading=10,
            alignment=TA_CENTER,
        ),
        "detail_label": ParagraphStyle(
            "detail_label", fontName="Helvetica-Bold", fontSize=6.0, leading=7.5,
            textColor=PDF_MUTED,
        ),
        "detail_value": ParagraphStyle(
            "detail_value", fontName="Helvetica", fontSize=8.2, leading=10.5,
            textColor=PDF_TEXT,
        ),
        "small": ParagraphStyle(
            "small", fontName="Helvetica", fontSize=7.5, leading=10,
            textColor=PDF_MUTED,
        ),
        "caption": ParagraphStyle(
            "caption", fontName="Helvetica", fontSize=6.5, leading=8,
            textColor=PDF_MUTED, alignment=TA_CENTER,
        ),
        "table_head": ParagraphStyle(
            "table_head", fontName="Helvetica-Bold", fontSize=7.5, leading=9.5,
            textColor=colors.white,
        ),
        "table_cell": ParagraphStyle(
            "table_cell", fontName="Helvetica", fontSize=8, leading=10,
            textColor=PDF_TEXT,
        ),
        "table_cell_bold": ParagraphStyle(
            "table_cell_bold", fontName="Helvetica-Bold", fontSize=8, leading=10,
            textColor=PDF_TEXT,
        ),
        "error": ParagraphStyle(
            "error", fontName="Helvetica", fontSize=8.2, leading=10.5,
            textColor=PDF_RED,
        ),
    }


def _pdf_status(item):
    message = str(item.get("message") or "").strip()
    if item.get("error"):
        return str(item.get("status") or "Error"), PDF_RED, PDF_RED_BG
    if message_is_valid(message):
        return message, PDF_GREEN, PDF_GREEN_BG
    if message:
        return message, PDF_NAVY, PDF_SOFT
    return str(item.get("status") or "Checked"), PDF_NAVY, PDF_SOFT


def _pdf_photo(photo, max_width=32 * mm, max_height=40 * mm):
    try:
        reader = ImageReader(io.BytesIO(photo))
        width, height = reader.getSize()
        if not width or not height:
            return None
        scale = min(max_width / width, max_height / height)
        return Image(io.BytesIO(photo), width=width * scale, height=height * scale)
    except Exception:
        return None


def _pdf_details_table(details, width, styles):
    rows = []
    for index in range(0, len(details), 2):
        pair = details[index:index + 2]
        row = []
        for detail in pair:
            row.append(Paragraph(
                _pdf_text(str(detail.get("label", "")).upper()), styles["detail_label"]
            ))
            row.append(Paragraph(
                _pdf_text(detail.get("value", ""), limit=800), styles["detail_value"]
            ))
        if len(pair) == 1:
            row.extend(["", ""])
        rows.append(row)

    table = Table(
        rows,
        colWidths=[width * 0.20, width * 0.30, width * 0.20, width * 0.30],
        hAlign="LEFT",
        splitByRow=0,
    )
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.35, PDF_BORDER),
    ]
    for row_index in range(len(rows)):
        if row_index % 2:
            commands.append((
                "BACKGROUND", (0, row_index), (-1, row_index),
                colors.HexColor("#f8fafc"),
            ))
    table.setStyle(TableStyle(commands))
    return table


def _pdf_record(item, styles, width):
    blocks = []
    status_text, _, status_bg = _pdf_status(item)
    serial = str(item.get("serial") or "-")

    heading = Table(
        [[
            Paragraph("Certificate serial " + _pdf_text(serial, limit=80), styles["record_title"]),
            Paragraph(_pdf_text(status_text, limit=90), styles["badge"]),
        ]],
        colWidths=[width - 52 * mm, 52 * mm],
    )
    heading.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PDF_NAVY),
        ("BACKGROUND", (1, 0), (1, 0), status_bg),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (0, 0), 9),
        ("RIGHTPADDING", (0, 0), (0, 0), 9),
        ("LEFTPADDING", (1, 0), (1, 0), 6),
        ("RIGHTPADDING", (1, 0), (1, 0), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    blocks.append(heading)
    blocks.append(Spacer(1, 2 * mm))

    meta = []
    if item.get("checked_at"):
        meta.append("Checked " + str(item["checked_at"]))
    doc_type = str(item.get("doc_type") or "").strip()
    if doc_type and doc_type.lower() != "not provided":
        meta.append("Document type: " + doc_type)
    if meta:
        blocks.append(Paragraph(_pdf_text("  |  ".join(meta), limit=200), styles["small"]))
        blocks.append(Spacer(1, 2 * mm))

    if item.get("error"):
        error_box = Table(
            [[Paragraph("<b>Error:</b> " + _pdf_text(item["error"], limit=1000), styles["error"])]],
            colWidths=[width],
        )
        error_box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PDF_RED_BG),
            ("BOX", (0, 0), (-1, -1), 0.5, PDF_RED),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        blocks.append(error_box)
        blocks.append(Spacer(1, 3 * mm))

    details = item.get("details") or []
    photo_image = _pdf_photo(item["photo"]) if item.get("photo") else None

    if photo_image is not None and details:
        photo_cell = Table(
            [[photo_image], [Paragraph("Photo on file", styles["caption"])]],
            colWidths=[38 * mm],
        )
        photo_cell.setStyle(TableStyle([
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BACKGROUND", (0, 0), (-1, -1), PDF_SURFACE),
            ("BOX", (0, 0), (-1, -1), 0.5, PDF_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ]))
        detail_width = width - 42 * mm
        body = Table(
            [[photo_cell, _pdf_details_table(details, detail_width, styles)]],
            colWidths=[42 * mm, detail_width],
            splitByRow=0,
        )
        body.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (0, 0), 4),
            ("RIGHTPADDING", (1, 0), (1, 0), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ]))
        blocks.append(body)
    elif details:
        blocks.append(_pdf_details_table(details, width, styles))
    elif photo_image is not None:
        blocks.append(photo_image)
    else:
        blocks.append(Paragraph("No certificate details were returned for this serial.", styles["small"]))

    blocks.append(HRFlowable(
        width="100%", thickness=0.6, color=PDF_BORDER,
        spaceBefore=0, spaceAfter=5 * mm,
    ))
    return blocks


def build_pdf(results, requested, generated_at):
    stream = io.BytesIO()
    styles = _pdf_styles()

    doc = BaseDocTemplate(
        stream,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=25 * mm,
        bottomMargin=20 * mm,
        title="Certificate Verification Report",
        author="Certificate Verifier",
        subject="Certificate verification results",
        creator="DIU Certificate Verifier",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="body")
    doc.addPageTemplates([PageTemplate(id="report", frames=[frame])])

    width = doc.width
    story = [
        Paragraph("VERIFICATION REPORT", styles["eyebrow"]),
        Paragraph("Certificate Verification Report", styles["title"]),
        Paragraph(
            f"Generated {_pdf_text(generated_at)} &nbsp;&middot;&nbsp; "
            f"{len(results)} serial{'s' if len(results) != 1 else ''} checked",
            styles["subtitle"],
        ),
        Spacer(1, 4 * mm),
    ]

    if requested:
        shown = " ".join(str(requested).split())
        if len(shown) > 300:
            shown = shown[:297] + "..."
        request_box = Table(
            [[Paragraph("<b>Requested input</b>&nbsp;&nbsp; " + _pdf_text(shown), styles["request_text"])]],
            colWidths=[width],
        )
        request_box.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PDF_SURFACE),
            ("BOX", (0, 0), (-1, -1), 0.5, PDF_BORDER),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(request_box)
        story.append(Spacer(1, 2.5 * mm))

    valid_count = sum(1 for item in results if message_is_valid(item.get("message")))
    error_count = sum(1 for item in results if item.get("error"))
    stats = [
        ("Serials checked", len(results), PDF_NAVY),
        ("Valid certificates", valid_count, PDF_GREEN),
        ("Records returned", len(results) - error_count, PDF_ACCENT),
        ("Errors", error_count, PDF_RED),
    ]
    value_cells = [
        Paragraph(str(value), ParagraphStyle(
            name=f"stat_{index}", parent=styles["stat_value"], textColor=color,
        ))
        for index, (_, value, color) in enumerate(stats)
    ]
    label_cells = [Paragraph(label, styles["stat_label"]) for label, _, _ in stats]
    stats_table = Table([value_cells, label_cells], colWidths=[width / 4] * 4)
    stats_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
        ("BOX", (0, 0), (-1, -1), 0.6, PDF_BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, PDF_BORDER),
        ("VALIGN", (0, 0), (-1, 0), "BOTTOM"),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 1),
        ("TOPPADDING", (0, 1), (-1, 1), 0),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 4 * mm))

    if len(results) > 1:
        story.append(Paragraph("Submission summary", styles["section"]))
        rows = [[
            Paragraph("#", styles["table_head"]),
            Paragraph("Serial", styles["table_head"]),
            Paragraph("Status", styles["table_head"]),
            Paragraph("Student name", styles["table_head"]),
        ]]
        for index, item in enumerate(results, start=1):
            status_text, status_color, _ = _pdf_status(item)
            student = next(
                (d.get("value") for d in item.get("details", []) if d.get("key") == "studentName"),
                "\u2014",
            )
            rows.append([
                Paragraph(str(index), styles["table_cell"]),
                Paragraph(_pdf_text(item.get("serial") or "\u2014", limit=80), styles["table_cell_bold"]),
                Paragraph(
                    f'<font color="{_hex(status_color)}">{_pdf_text(status_text, limit=120)}</font>',
                    styles["table_cell"],
                ),
                Paragraph(_pdf_text(student, limit=200), styles["table_cell"]),
            ])
        summary = Table(
            rows,
            colWidths=[10 * mm, 36 * mm, 48 * mm, width - 94 * mm],
            repeatRows=1,
        )
        commands = [
            ("BACKGROUND", (0, 0), (-1, 0), PDF_NAVY),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LINEBELOW", (0, 0), (-1, -1), 0.35, PDF_BORDER),
        ]
        for row_index in range(1, len(rows)):
            if row_index % 2 == 0:
                commands.append((
                    "BACKGROUND", (0, row_index), (-1, row_index),
                    colors.HexColor("#f8fafc"),
                ))
        summary.setStyle(TableStyle(commands))
        story.append(summary)
        story.append(Spacer(1, 5 * mm))

    record_flows = [_pdf_record(item, styles, width) for item in results]
    if record_flows:
        # Keep the section heading with the first record so it never sits alone.
        story.append(KeepTogether([
            Paragraph("Detailed results", styles["section"]),
            *record_flows[0],
        ]))
        for flows in record_flows[1:]:
            story.append(CondPageBreak(55 * mm))
            story.append(KeepTogether(flows))

    story.append(Paragraph(
        "Verification responses reflect the information returned by the institutional certificate API "
        "at the time of lookup. This report is intended only for authorized verification purposes.",
        styles["small"],
    ))

    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _ReportCanvas(
            *args, generated_label=f"Generated {generated_at}", **kwargs
        ),
    )
    stream.seek(0)
    return stream


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'self'; base-uri 'self'"
    )
    return response


@app.get("/")
def index():
    return render_template(
        "index.html",
        example="1004234",
        max_serials=MAX_SERIALS_PER_SUBMISSION,
        max_range=MAX_RANGE_SPAN,
    )


@app.post("/verify")
def verify():
    validate_csrf()
    apply_rate_limit()

    try:
        serials = parse_serials(request.form.get("serials", ""))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))

    requested = request.form.get("serials", "").strip()
    results = verify_many(serials)

    token = secrets.token_urlsafe(24)
    RESULTS[token] = {
        "results": results,
        "requested": requested,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    while len(RESULTS) > 50:
        RESULTS.pop(next(iter(RESULTS)))

    return render_template(
        "results.html", results=results, token=token, requested=requested
    )


@app.get("/pdf/<token>")
def download_pdf(token):
    entry = RESULTS.get(token)
    if entry is None:
        abort(404, "This temporary result has expired or the server restarted.")

    results = entry["results"]
    requested = entry.get("requested", "")
    generated_at = entry.get("generated_at") or datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    stream = build_pdf(results, requested, generated_at)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    return send_file(
        stream,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"certificate-verification-report-{stamp}.pdf",
    )


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", message=error.description), 400


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", message=error.description), 404


@app.errorhandler(429)
def rate_limited(error):
    return render_template("error.html", message=error.description), 429


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
