"""
Word (.docx) report generation using python-docx.
Configures complex script fonts (w:cs) to render Devanagari (Hindi/Marathi) accurately.
"""

import io
import docx
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from app.core.schema import ReportRequest
from app.report.builder import build_report_context

DEVANAGARI_FONT = "Noto Sans Devanagari"
LATIN_FONT = "Inter"


def set_run_fonts(run, font_name: str = DEVANAGARI_FONT):
    """Sets ASCII, High-ANSI, and Complex Script fonts for a text run."""
    run.font.name = font_name
    rPr = run._r.get_or_add_rPr()
    rFonts = OxmlElement("w:rFonts")
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rPr.append(rFonts)


def generate_docx(request: ReportRequest) -> bytes:
    """Builds a structured Word document report with full Marathi/Hindi font support."""
    context = build_report_context(request)
    labels = context["labels"]
    font_name = DEVANAGARI_FONT if context["lang"] in ["hi", "mr"] else LATIN_FONT

    doc = docx.Document()

    # Document Title
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run_title = p_title.add_run(context["title"])
    run_title.bold = True
    run_title.font.size = Pt(22)
    run_title.font.color.rgb = RGBColor(30, 58, 138)  # Deep blue
    set_run_fonts(run_title, font_name)

    # Subtitle / Target info
    p_sub = doc.add_paragraph()
    run_sub = p_sub.add_run(f"Target: {context['target_summary']}  |  {labels['generated_at']}: {context['generated_at']}")
    run_sub.font.size = Pt(10)
    run_sub.font.color.rgb = RGBColor(100, 116, 139)
    set_run_fonts(run_sub, font_name)

    # Disclaimer Section
    p_disc = doc.add_paragraph()
    run_disc_title = p_disc.add_run(f"[{labels['disclaimer_title']}]\n")
    run_disc_title.bold = True
    run_disc_title.font.color.rgb = RGBColor(37, 99, 235)
    set_run_fonts(run_disc_title, font_name)

    run_disc_body = p_disc.add_run(context["disclaimer"])
    run_disc_body.font.size = Pt(9.5)
    run_disc_body.font.italic = True
    set_run_fonts(run_disc_body, font_name)

    # Summary Table Heading
    p_sum_head = doc.add_paragraph()
    p_sum_head.paragraph_format.space_before = Pt(14)
    run_sum_head = p_sum_head.add_run(labels["summary_title"])
    run_sum_head.bold = True
    run_sum_head.font.size = Pt(14)
    run_sum_head.font.color.rgb = RGBColor(15, 23, 42)
    set_run_fonts(run_sum_head, font_name)

    # Summary Table
    results = context["results"]
    table_sum = doc.add_table(rows=1, cols=4)
    table_sum.style = "Light Shading Accent 1" if "Light Shading Accent 1" in [s.name for s in doc.styles] else "Table Grid"

    hdr_cells = table_sum.rows[0].cells
    hdr_titles = [labels["tool_col"], labels["input_col"], labels["status_col"], labels["findings_count_col"]]
    for i, title in enumerate(hdr_titles):
        hdr_cells[i].text = title
        set_run_fonts(hdr_cells[i].paragraphs[0].runs[0], font_name)

    for item in results:
        row_cells = table_sum.add_row().cells
        row_cells[0].text = item["tool_name"]
        row_cells[1].text = item["input"]
        row_cells[2].text = item["status"].upper()
        row_cells[3].text = str(len(item["findings"]))
        for cell in row_cells:
            for p in cell.paragraphs:
                for r in p.runs:
                    set_run_fonts(r, font_name)

    # Detailed Findings Section
    p_det_head = doc.add_paragraph()
    p_det_head.paragraph_format.space_before = Pt(18)
    run_det_head = p_det_head.add_run(labels["detailed_section"])
    run_det_head.bold = True
    run_det_head.font.size = Pt(14)
    run_det_head.font.color.rgb = RGBColor(15, 23, 42)
    set_run_fonts(run_det_head, font_name)

    for item in results:
        p_tool = doc.add_paragraph()
        p_tool.paragraph_format.space_before = Pt(10)
        run_tool = p_tool.add_run(f"• {item['tool_name']} ({item['input']})")
        run_tool.bold = True
        run_tool.font.size = Pt(11.5)
        run_tool.font.color.rgb = RGBColor(30, 64, 175)
        set_run_fonts(run_tool, font_name)

        if item["findings"]:
            table_find = doc.add_table(rows=1, cols=2)
            table_find.style = "Table Grid"
            t_hdr = table_find.rows[0].cells
            t_hdr[0].text = labels.get("param_col", "Parameter / Finding")
            t_hdr[1].text = labels.get("val_col", "Value")
            set_run_fonts(t_hdr[0].paragraphs[0].runs[0], font_name)
            set_run_fonts(t_hdr[1].paragraphs[0].runs[0], font_name)

            for f in item["findings"]:
                f_row = table_find.add_row().cells
                f_row[0].text = f["label"]
                f_row[1].text = f["value"]
                for cell in f_row:
                    for p in cell.paragraphs:
                        for r in p.runs:
                            set_run_fonts(r, font_name)

        if item.get("raw"):
            p_raw_title = doc.add_paragraph()
            run_raw_title = p_raw_title.add_run(labels.get("raw_title", "Raw Output:"))
            run_raw_title.font.size = Pt(9)
            run_raw_title.font.color.rgb = RGBColor(100, 116, 139)
            set_run_fonts(run_raw_title, font_name)

            p_raw = doc.add_paragraph()
            run_raw = p_raw.add_run(item["raw"])
            run_raw.font.name = "Consolas"
            run_raw.font.size = Pt(8)

    # Footer note
    p_foot = doc.add_paragraph()
    p_foot.paragraph_format.space_before = Pt(20)
    p_foot.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_foot = p_foot.add_run(labels["footer_note"])
    run_foot.font.size = Pt(8.5)
    run_foot.font.color.rgb = RGBColor(148, 163, 184)
    set_run_fonts(run_foot, font_name)

    buffer = io.BytesIO()
    doc.save(buffer)
    buffer.seek(0)
    return buffer.getvalue()
