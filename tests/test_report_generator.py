"""These tests use made-up analysis dictionaries. They are not real files or real detections."""
import unittest

from backend.reports.report_generator import build_report


def category(key, confidence="None", **extra):
    base = {
        "key": key, "title": key + " Indicators", "confidence": confidence, "apis": [], "strings": [],
        "strings_total": 0, "yara_rules": [], "structural": [], "combinations": [], "mitre": [],
        "explanation": "Ability explanation.", "limitations": "Legitimate software does this too.", "basis": [],
    }
    base.update(extra)
    return base


def full_analysis(**changes):
    row_cells = [0, 1, 2, 3, 4] * 9 + [0, 1, 2]
    analysis = {
        "investigation_id": "MV-20261113-ABCDEF",
        "created_at": "2026-11-13 06:52:29 UTC",
        "file_name": "sample.exe",
        "size_bytes": 360448,
        "sha256": "a" * 64,
        "md5": "b" * 32,
        "file_entropy": 6.48,
        "pe": {
            "file_kind": "EXE (program)", "architecture": "x64 (64-bit)", "format": "PE32+ (64-bit)",
            "subsystem": "Windows GUI", "compile_time_utc": "1979-02-19 18:32:04 UTC",
            "entry_point_rva": "0x19C0", "image_base": "0x140000000", "number_of_sections": 2,
        },
        "risk": {
            "score": 45, "category": "Moderate", "summary": "2 of 8 indicator groups added points.",
            "disclaimer": "This score is a heuristic.",
            "factors": [
                {"key": "api_combinations", "label": "Suspicious API combinations", "points": 15, "max": 30, "evidence": ["Classic process injection (Medium confidence, +15)"]},
                {"key": "capabilities", "label": "Capability hints (single APIs)", "points": 3, "max": 6, "evidence": ["Persistence APIs present"]},
            ],
        },
        "intent": {
            "summary": "1 of 2 categories has some supporting evidence.", "note": "Inferred from static evidence.",
            "categories": [
                category("Process Injection", "Medium", apis=[{"api": "VirtualAllocEx", "dll": "kernel32.dll"}],
                         combinations=["Classic process injection"], strings_total=0,
                         mitre=[{"id": "T1055", "name": "Process Injection", "why": "x"}]),
                category("Credential Access"),
            ],
        },
        "timeline": {
            "label": "Static hypothesis", "note": "Order is a presentation choice.", "summary": "1 possible event.",
            "events": [
                {"step": 1, "key": "entry", "title": "Program entry point", "confidence": "Informational",
                 "evidence": ["Entry point RVA: 0x19C0"], "explanation": "Structure only.", "limitation": "Expected."},
                {"step": 2, "key": "injection", "title": "Possible memory manipulation", "confidence": "Medium",
                 "evidence": [f"Imported API: API{i}" for i in range(12)], "explanation": "APIs imported.", "limitation": "Legitimate uses exist."},
            ],
        },
        "sections": [
            {"name": ".text", "virtual_size": 157666, "raw_size": 159744, "entropy": 6.24, "permissions": "R-X", "flags": []},
            {"name": ".packed", "virtual_size": 4096, "raw_size": 4096, "entropy": 7.8, "permissions": "RWX",
             "flags": [{"text": "High entropy", "explanation": "x"}, {"text": "Writable + executable", "explanation": "y"}]},
        ],
        "imports": {
            "dll_count": 2, "api_count": 3, "ordinal_imports": 1, "dlls": [],
            "capabilities": [{"api": "RegSetValueExW", "dll": "advapi32.dll", "category": "Persistence", "description": "Writes a registry value."}],
            "combinations": [{"name": "Classic process injection", "apis_found": ["OpenProcess", "VirtualAllocEx"], "confidence": "Medium", "explanation": "x"}],
        },
        "strings": {
            "unique": 1234, "total_found": 2000,
            "category_counts": {"URL": 1, "PowerShell": 1},
            "items": [
                {"value": "https://example.test/a", "encoding": "ASCII", "categories": ["URL"]},
                {"value": "powershell -enc AAA", "encoding": "ASCII", "categories": ["PowerShell"]},
            ],
        },
        "yara": {
            "available": True, "rules_loaded": 5,
            "matches": [{
                "rule": "R1", "description": "d", "severity": "medium", "category": "Process Injection",
                "reference": "r", "limitation": "l",
                "evidence": [{"identifier": "$a", "offset": "0x10", "data": "VirtualAllocEx"}],
            }],
        },
        "dna": {
            "id": "MVD1-AAAAAAAA-BBBBBBBB-CCCCCCCC", "sha256": "c" * 64, "note": "A reproducible fingerprint.",
            "rows": [
                {"key": "apis", "label": "Imported APIs", "cells": row_cells, "token_count": 310},
                {"key": "entropy", "label": "Entropy distribution", "cells": [0, 1, 0, 2, 0, 3, 4, 0, 0], "token_count": 8},
            ],
        },
    }
    analysis.update(changes)
    return analysis


class ReportTests(unittest.TestCase):
    def test_the_report_is_a_pdf_file(self):
        pdf = build_report(full_analysis())
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertIn(b"%%EOF", pdf[-64:])
        self.assertGreater(len(pdf), 3000)

    def test_the_investigation_id_is_recorded_in_the_pdf_metadata(self):
        pdf = build_report(full_analysis())
        self.assertIn(b"MV-20261113-ABCDEF", pdf)

    def test_hostile_text_from_a_file_cannot_break_the_report(self):
        hostile = "</para><font size=999><b>&lt;script&gt; \x00\x01 \u65e5\u672c\u8a9e"
        analysis = full_analysis(
            file_name="<b>evil&.exe",
            strings={
                "unique": 3, "total_found": 3, "category_counts": {"URL": 1, "PowerShell": 1},
                "items": [
                    {"value": hostile, "encoding": "UTF-16", "categories": ["URL", "PowerShell"]},
                    {"value": "<" * 500, "encoding": "ASCII", "categories": ["URL"]},
                ],
            },
            sections=[{"name": "<.x>&", "virtual_size": 1, "raw_size": 1, "entropy": 1.0, "permissions": "R--",
                       "flags": [{"text": hostile, "explanation": hostile}]}],
        )
        self.assertTrue(build_report(analysis).startswith(b"%PDF"))

    def test_a_report_with_many_findings_can_be_built(self):
        many = full_analysis()
        many["imports"]["capabilities"] = [
            {"api": f"Api{i}", "dll": "k.dll", "category": "Persistence", "description": "d"} for i in range(80)
        ]
        many["yara"]["matches"] = many["yara"]["matches"] * 6
        self.assertTrue(build_report(many).startswith(b"%PDF"))

    def test_an_almost_empty_analysis_still_produces_a_report(self):
        minimal = {"file_name": "x.exe", "size_bytes": 1, "sha256": "a" * 64, "md5": "b" * 32}
        self.assertTrue(build_report(minimal).startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()