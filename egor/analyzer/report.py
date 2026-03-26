"""Генерация отчётов в JSON и PDF (reportlab)."""
import json
import os
from datetime import datetime, UTC


def generate_json_report(session_id: str, results: dict) -> str:
    return json.dumps({
        "rst_version": "0.2.0",
        "session_id":  session_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "results":     results,
    }, ensure_ascii=False, indent=2)


def generate_pdf_report(session_id: str, results: dict, output_path: str) -> str:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors
    except ImportError:
        raise RuntimeError("reportlab not installed")

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            leftMargin=2*cm, rightMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle("title", parent=styles["Title"], fontSize=16, spaceAfter=12)
    story.append(Paragraph("РСТ — Отчёт об анализе поверхности атаки", title_style))
    story.append(Paragraph(f"Сессия: {session_id}", styles["Normal"]))
    story.append(Paragraph(f"Дата: {datetime.now(UTC).strftime('%d.%m.%Y %H:%M UTC')}", styles["Normal"]))
    story.append(Spacer(1, 0.5*cm))

    story.append(Paragraph("1. Поверхность атаки", styles["Heading2"]))
    attack_surface = results.get("attack_surface", [])
    if attack_surface:
        data = [["PID", "Процесс", "Syscalls", "Файлы", "Соединения"]]
        for proc in attack_surface:
            data.append([
                str(proc.get("pid", "")), proc.get("name", ""),
                str(proc.get("syscall_count", 0)),
                str(len(proc.get("unique_files", []))),
                str(len(proc.get("connections", []))),
            ])
        t = Table(data, colWidths=[2*cm, 5*cm, 3*cm, 3*cm, 3*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("Помеченных процессов не обнаружено.", styles["Normal"]))

    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("2. Сетевые соединения", styles["Heading2"]))
    net = results.get("network_summary", [])
    if net:
        data = [["Источник", "Назначение", "Протокол", "Пакетов"]]
        for c in net[:20]:
            data.append([
                f"{c.get('src')}:{c.get('sport')}", f"{c.get('dst')}:{c.get('dport')}",
                c.get("proto", ""), str(c.get("count", 0)),
            ])
        t = Table(data, colWidths=[5*cm, 5*cm, 3*cm, 3*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f5f5")]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
        ]))
        story.append(t)

    doc.build(story)
    return output_path
