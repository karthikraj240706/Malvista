"""PDF report generator. Builds a report from a SAVED analysis.
Every value is escaped before it is placed in the document, because extracted strings come from untrusted files."""
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.intelligence.explanation_engine import answer_question

NAVY = colors.HexColor("#0b1220")
INK = colors.HexColor("#1f2937")
GREY = colors.HexColor("#6b7280")
LINE = colors.HexColor("#d1d5db")
CYAN = colors.HexColor("#0e7490")
ZEBRA = colors.HexColor("#f3f4f6")

BAND_HEX = {"Low": "#16a34a", "Guarded": "#0891b2", "Moderate": "#ca8a04", "High": "#ea580c", "Critical": "#dc2626"}
LEVEL_HEX = ["#e5e7eb", "#bfe3ee", "#6cc0d8", "#1f93b5", "#0b4f6c"]
FULL_WIDTH = 17 * cm
SCORED_STRING_CATEGORIES = {"PowerShell", "CMD / script host", "Persistence-related", "IP address", "Suspicious keyword"}

GRID = [
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ("GRID", (0, 0), (-1, -1), 0.4, LINE),
    ("LEFTPADDING", (0, 0), (-1, -1), 4),
    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ("TOPPADDING", (0, 0), (-1, -1), 3),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
]


def _make_styles():
    base = getSampleStyleSheet()

    def style(name, parent="BodyText", **kw):
        return ParagraphStyle(name, parent=base[parent], **kw)

    return {
        "brand": style("brand", fontName="Helvetica-Bold", fontSize=11, leading=14, textColor=CYAN, spaceAfter=2),
        "title": style("title", "Title", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=NAVY, alignment=TA_LEFT, spaceAfter=4),
        "sub": style("sub", fontSize=10, leading=13, textColor=GREY, spaceAfter=10),
        "h1": style("h1", "Heading2", fontName="Helvetica-Bold", fontSize=13.5, leading=17, textColor=NAVY, spaceBefore=14, spaceAfter=6, keepWithNext=1),
        "h2": style("h2", "Heading3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=CYAN, spaceBefore=8, spaceAfter=3, keepWithNext=1),
        "body": style("body", fontName="Helvetica", fontSize=9.5, leading=13, textColor=INK, spaceAfter=4),
        "small": style("small", fontName="Helvetica", fontSize=8, leading=10.5, textColor=GREY, spaceAfter=3),
        "cell": style("cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=INK, wordWrap="CJK"),
        "cellb": style("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=INK, wordWrap="CJK"),
        "cellh": style("cellh", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white, wordWrap="CJK"),
        "mono": style("mono", fontName="Courier", fontSize=8, leading=10, textColor=INK, wordWrap="CJK"),
        "bullet": style("bullet", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK, leftIndent=14, bulletIndent=3, spaceAfter=2),
        "dna": style("dna", fontName="Courier-Bold", fontSize=14, leading=18, textColor=CYAN),
    }


STYLES = _make_styles()


def _t(value, limit=None):
    """Make any value safe for a PDF paragraph: printable Latin-1 only, shortened, and XML-escaped."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    text = text.encode("latin-1", "replace").decode("latin-1")
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    return escape(text)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _p(value, style="body", limit=None):
    return Paragraph(_t(value, limit), STYLES[style])


def _title_for(number, text):
    return Paragraph(_t(f"{number}. {text}"), STYLES["h1"])


def _bullets(lines, limit=220):
    return [Paragraph(_t(line, limit), STYLES["bullet"], bulletText="-") for line in lines]


def _kv_table(pairs, mono_keys=()):
    rows = []
    for label, value in pairs:
        rows.append([_p(label, "cellb"), _p(value, "mono" if label in mono_keys else "cell")])
    table = Table(rows, colWidths=[4.2 * cm, 12.8 * cm])
    table.setStyle(TableStyle(GRID + [("BACKGROUND", (0, 0), (0, -1), ZEBRA)]))
    return table


def _data_table(header, rows, widths):
    if not rows:
        rows = [["None"] + [""] * (len(header) - 1)]
    data = [[_p(h, "cellh") for h in header]]
    for row in rows:
        data.append([cell if not isinstance(cell, str) else _p(cell, "cell", 600) for cell in row])
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle(GRID + [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ZEBRA]),
    ]))
    return table


def _notice(text):
    table = Table([[_p(text, "cell")]], colWidths=[FULL_WIDTH])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fef9c3")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#ca8a04")),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


def _meter(score, hex_color):
    total = 14 * cm
    filled = max(0.01 * cm, total * max(0, min(100, score)) / 100)
    rest = max(0.01 * cm, total - filled)
    table = Table([["", ""]], colWidths=[filled, rest], rowHeights=[0.4 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, 0), colors.HexColor(hex_color)),
        ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#e5e7eb")),
    ]))
    table.hAlign = "LEFT"
    return table


def _dna_grid(cells, width):
    count = max(1, len(cells))
    table = Table([[""] * count], colWidths=[width / count] * count, rowHeights=[0.38 * cm])
    style = [("LINEAFTER", (0, 0), (-1, -1), 0.8, colors.white)]
    for index, level in enumerate(cells):
        level = max(0, min(4, _int(level)))
        style.append(("BACKGROUND", (index, 0), (index, 0), colors.HexColor(LEVEL_HEX[level])))
    table.setStyle(TableStyle(style))
    return table


def _cover(a):
    return [
        Paragraph("MALVISTA", STYLES["brand"]),
        Paragraph("Static Malware Intelligence Report", STYLES["title"]),
        _p("Don't just detect malware. Understand its intentions.", "sub"),
        _kv_table(
            [
                ("Investigation ID", a.get("investigation_id") or "Not saved"),
                ("Analysis date", a.get("created_at") or "Unknown"),
                ("Report generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
                ("File name", a.get("file_name", "")),
                ("SHA-256", a.get("sha256", "")),
            ],
            mono_keys=("Investigation ID", "SHA-256"),
        ),
        Spacer(1, 8),
        _notice(
            "Educational static analysis. The file was never executed. This report is a heuristic assessment. "
            "It is not an antivirus verdict and does not state that the file is safe or malicious."
        ),
    ]


def _summary(a):
    risk = a.get("risk", {})
    score = _int(risk.get("score", 0))
    band = str(risk.get("category", "Low"))
    hex_color = BAND_HEX.get(band, "#6b7280")
    head = Table(
        [[
            Paragraph(f'<font size="28"><b>{score}</b></font><font size="12"> / 100</font>', STYLES["body"]),
            Paragraph(f'<font size="14" color="{hex_color}"><b>{_t(band)} risk</b></font>', STYLES["body"]),
        ]],
        colWidths=[5 * cm, 12 * cm],
    )
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0)]))

    imports = a.get("imports", {})
    yara = a.get("yara", {})
    intent = a.get("intent", {})
    counts = a.get("strings", {}).get("category_counts", {})
    with_evidence = [c for c in intent.get("categories", []) if c.get("confidence") not in (None, "None")]
    events = [e for e in a.get("timeline", {}).get("events", []) if e.get("key") != "entry"]
    glance = _kv_table([
        ("Imported DLLs / functions", f"{_int(imports.get('dll_count'))} / {_int(imports.get('api_count'))}"),
        ("Suspicious API combinations", str(len(imports.get("combinations", [])))),
        ("YARA rules matched", f"{len(yara.get('matches', []))} of {_int(yara.get('rules_loaded'))}"),
        ("Capability categories with evidence", f"{len(with_evidence)} of {len(intent.get('categories', []))}"),
        ("Possible capability events", str(len(events))),
        ("Flagged string categories", str(sum(1 for n in counts.values() if n))),
    ])

    story = [
        Paragraph("Executive summary", STYLES["h1"]),
        head,
        Spacer(1, 4),
        _meter(score, hex_color),
        Spacer(1, 6),
        _p(risk.get("summary", ""), "body"),
        Paragraph("Findings at a glance", STYLES["h2"]),
        glance,
        Paragraph("In plain language", STYLES["h2"]),
    ]
    for paragraph in answer_question(a, "Explain this analysis like I'm a beginner.")["answer"]:
        story.append(_p(paragraph, "body"))
    return story


def _file_section(a):
    pe = a.get("pe", {})
    pairs = [
        ("File name", a.get("file_name", "")),
        ("Size", f"{_int(a.get('size_bytes')):,} bytes"),
        ("SHA-256", a.get("sha256", "")),
        ("MD5", a.get("md5", "")),
        ("File type", pe.get("file_kind", "")),
        ("Architecture", pe.get("architecture", "")),
        ("Format", pe.get("format", "")),
        ("Subsystem", pe.get("subsystem", "")),
        ("Compile time", f"{pe.get('compile_time_utc', '')} (compile timestamps can be manipulated and should never be trusted on their own)"),
        ("Entry point (RVA)", pe.get("entry_point_rva", "")),
        ("Image base", pe.get("image_base", "")),
        ("Number of sections", pe.get("number_of_sections", "")),
        ("Whole-file entropy", f"{a.get('file_entropy', '')} / 8"),
    ]
    return [_title_for(1, "File identification and PE structure"), _kv_table(pairs, mono_keys=("SHA-256", "MD5"))]


def _risk_section(a):
    risk = a.get("risk", {})
    rows = []
    for f in risk.get("factors", []):
        rows.append([
            f.get("label", ""),
            str(_int(f.get("points"))),
            str(_int(f.get("max"))),
            "; ".join(f.get("evidence", [])) or "None found",
        ])
    return [
        _title_for(2, "Risk assessment (explainable score)"),
        _p(f"Score: {_int(risk.get('score'))} / 100 ({risk.get('category', '')}). Each row shows how many points an indicator group added.", "body"),
        _data_table(["Indicator group", "Points", "Max", "Evidence"], rows, [4.6 * cm, 1.6 * cm, 1.4 * cm, 9.4 * cm]),
        Spacer(1, 4),
        _p(risk.get("disclaimer", ""), "small"),
    ]


def _intent_section(a):
    intent = a.get("intent", {})
    categories = intent.get("categories", [])
    rows = []
    for c in categories:
        counts = f"{len(c.get('apis', []))} API(s), {_int(c.get('strings_total'))} string(s), {len(c.get('yara_rules', []))} YARA rule(s)"
        mitre = "; ".join(f"{m.get('id', '')} {m.get('name', '')}" for m in c.get("mitre", [])) or "None referenced"
        confidence = "No evidence" if c.get("confidence") in (None, "None") else str(c.get("confidence"))
        rows.append([c.get("title", ""), confidence, counts, mitre])
    story = [
        _title_for(3, "Malware intent mapping"),
        _p(intent.get("summary", ""), "body"),
        _data_table(["Category", "Confidence", "Evidence found", "MITRE ATT&CK reference"], rows, [5.2 * cm, 2.6 * cm, 5.2 * cm, 4.0 * cm]),
        Spacer(1, 4),
        _p(intent.get("note", ""), "small"),
    ]
    for c in categories:
        if c.get("confidence") in (None, "None"):
            continue
        block = [
            Paragraph(f"<b>{_t(c.get('title', ''))}</b> ({_t(c.get('confidence', ''))} confidence)", STYLES["body"]),
            _p(c.get("explanation", ""), "small", 500),
            _p("Limitations: " + str(c.get("limitations", "")), "small", 400),
        ]
        story.append(KeepTogether(block))
    return story


def _timeline_section(a):
    timeline = a.get("timeline", {})
    story = [
        _title_for(4, "Suspicion timeline (static hypothesis)"),
        _notice("Static hypothesis, not an execution trace. The file was never run, and every event below is listed only because the evidence shown with it was extracted from the file."),
        Spacer(1, 4),
        _p(timeline.get("note", ""), "small"),
    ]
    events = timeline.get("events", [])
    if not events:
        story.append(_p("No events were generated.", "body"))
    for e in events:
        evidence = e.get("evidence", [])
        block = [Paragraph(f"<b>{_t(e.get('step', ''))}. {_t(e.get('title', ''))}</b> ({_t(e.get('confidence', ''))})", STYLES["body"])]
        block += _bullets(evidence[:4], 160)
        if len(evidence) > 4:
            block.append(_p(f"...and {len(evidence) - 4} more evidence line(s).", "small"))
        block.append(_p("Why it is listed: " + str(e.get("explanation", "")), "small", 400))
        story.append(KeepTogether(block))
    return story


def _sections_section(a):
    rows = []
    for s in a.get("sections", []):
        flags = "; ".join(f.get("text", "") for f in s.get("flags", [])) or "None"
        rows.append([
            s.get("name", ""),
            f"{_int(s.get('virtual_size')):,}",
            f"{_int(s.get('raw_size')):,}",
            f"{float(s.get('entropy', 0) or 0):.2f}",
            s.get("permissions", ""),
            flags,
        ])
    return [
        _title_for(5, "Section and entropy analysis"),
        _data_table(["Name", "Virtual size", "Raw size", "Entropy", "Perms", "Flags"], rows, [3.0 * cm, 2.6 * cm, 2.6 * cm, 1.8 * cm, 1.8 * cm, 5.2 * cm]),
        Spacer(1, 4),
        _p("Entropy is measured from 0 to 8. Very high entropy can mean packing or encryption, but compressed images and resources look the same, so it is a lead and not evidence of malware.", "small"),
    ]


def _imports_section(a):
    imports = a.get("imports", {})
    story = [
        _title_for(6, "Import and API analysis"),
        _p(f"{_int(imports.get('dll_count'))} DLLs and {_int(imports.get('api_count'))} imported functions"
           + (f", plus {_int(imports.get('ordinal_imports'))} imported by number only." if imports.get("ordinal_imports") else "."), "body"),
        Paragraph("Suspicious API combinations", STYLES["h2"]),
    ]
    combos = imports.get("combinations", [])
    if combos:
        for c in combos:
            story.append(Paragraph(f"<b>{_t(c.get('name', ''))}</b> ({_t(c.get('confidence', ''))} confidence): {_t(', '.join(c.get('apis_found', [])), 300)}", STYLES["body"]))
    else:
        story.append(_p("No suspicious API combinations were found.", "body"))
    story.append(Paragraph("Capability hints (single APIs are weak evidence)", STYLES["h2"]))
    rows = [[c.get("api", ""), c.get("dll", ""), c.get("category", ""), c.get("description", "")] for c in imports.get("capabilities", [])]
    story.append(_data_table(["API", "DLL", "Category", "What it may indicate"], rows, [3.6 * cm, 5.2 * cm, 3.0 * cm, 5.2 * cm]))
    return story


def _strings_section(a):
    strings = a.get("strings", {})
    counts = strings.get("category_counts", {})
    items = strings.get("items", [])
    rows = []
    for name, count in counts.items():
        if not count:
            continue
        examples = [i.get("value", "") for i in items if name in i.get("categories", [])][:3]
        shown = Paragraph("<br/>".join(_t(e, 100) for e in examples) or "(examples not stored)", STYLES["mono"])
        scored = "adds points" if name in SCORED_STRING_CATEGORIES else "review only"
        rows.append([name, str(_int(count)), scored, shown])
    return [
        _title_for(7, "Strings"),
        _p(f"{_int(strings.get('unique')):,} unique strings were found. Flags are leads, not verdicts: normal programs contain URLs, file paths and executable names.", "body"),
        _data_table(["Category", "Count", "Scoring", "Examples (up to 3)"], rows, [3.4 * cm, 1.6 * cm, 2.4 * cm, 9.6 * cm]),
    ]


def _yara_section(a):
    yara = a.get("yara", {})
    story = [_title_for(8, "YARA detections")]
    if not yara.get("available", False):
        story.append(_p("YARA scanning was unavailable for this analysis.", "body"))
        return story
    matches = yara.get("matches", [])
    if not matches:
        story.append(_p(f"{_int(yara.get('rules_loaded'))} rules were checked and none matched. That does not prove the file is safe.", "body"))
    for m in matches:
        pairs = [
            ("Rule", f"{m.get('rule', '')} ({m.get('severity', '')})"),
            ("Description", m.get("description", "")),
            ("Category", m.get("category", "")),
            ("Reference", m.get("reference", "")),
            ("Limitation", m.get("limitation", "")),
        ]
        for e in m.get("evidence", [])[:5]:
            pairs.append(("Evidence", f"{e.get('identifier', '')} at {e.get('offset', '')}: {e.get('data', '')}"))
        story.append(KeepTogether([_kv_table(pairs), Spacer(1, 6)]))
    story.append(_p("YARA rules look for text or byte patterns. A match is evidence to review, not a verdict. The rules used are simple demonstration rules written for this project.", "small"))
    return story


def _dna_section(a):
    dna = a.get("dna", {})
    story = [
        _title_for(9, "Digital DNA fingerprint"),
        Paragraph(_t(dna.get("id", "")), STYLES["dna"]),
        _p("SHA-256 of the feature set: " + str(dna.get("sha256", "")), "mono"),
        Spacer(1, 4),
        _p(dna.get("note", ""), "small"),
    ]
    for row in dna.get("rows", []):
        label = f"{row.get('label', '')} ({_int(row.get('token_count'))})"
        line = Table([[_p(label, "cell"), _dna_grid(row.get("cells", []), 9.4 * cm)]], colWidths=[7.4 * cm, 9.6 * cm])
        line.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        story.append(line)
    story.append(_p("Each row is one family of features. Every feature is hashed to a cell, and darker cells hold more features.", "small"))
    return story


def _recommendations_section(a):
    answer = answer_question(a, "What additional investigation should be performed?")
    story = [_title_for(10, "Analyst recommendations")]
    for paragraph in answer["answer"]:
        story.append(_p(paragraph, "body"))
    for number, step in enumerate(answer["evidence"], start=1):
        story.append(Paragraph(_t(step, 500), STYLES["bullet"], bulletText=f"{number}."))
    return story


def _limitations_section():
    lines = [
        "This is a static analysis. The file was never executed, so nothing about its runtime behavior was observed.",
        "The risk score is a heuristic. It is not a calibrated probability of infection. A low score does not prove a file is safe, and a high score does not prove it is malicious.",
        "The risk score comes from the transparent rule-based engine. No machine learning model contributed to this report.",
        "Capability categories and the suspicion timeline are hypotheses inferred from static evidence. Their order is a presentation choice and is not an execution trace.",
        "Compile timestamps can be manipulated. High entropy can come from compression and not from packing or encryption.",
        "Similarity or a matching rule alone does not establish that a file belongs to a malware family.",
        "The YARA rules are simple demonstration rules and are not a complete detection set.",
        "MALVISTA is an educational tool and is not a replacement for antivirus software.",
    ]
    return [_title_for(11, "Important limitations")] + _bullets(lines, 400)


def _make_footer(label):
    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(2 * cm, 1.1 * cm, f"MALVISTA - {label} - Educational static analysis. The file was never executed.")
        canvas.drawRightString(A4[0] - 2 * cm, 1.1 * cm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def build_report(analysis):
    """Return the PDF bytes for one saved analysis."""
    investigation_id = _t(analysis.get("investigation_id") or "unsaved", 40)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=1.8 * cm,
        bottomMargin=2 * cm,
        title=f"MALVISTA Report {investigation_id}",
        author="MALVISTA",
        subject="Static malware analysis report",
    )
    story = []
    story += _cover(analysis)
    story += _summary(analysis)
    story += _file_section(analysis)
    story += _risk_section(analysis)
    story += _intent_section(analysis)
    story += _timeline_section(analysis)
    story += _sections_section(analysis)
    story += _imports_section(analysis)
    story += _strings_section(analysis)
    story += _yara_section(analysis)
    story += _dna_section(analysis)
    story += _recommendations_section(analysis)
    story += _limitations_section()
    footer = _make_footer(investigation_id)
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()