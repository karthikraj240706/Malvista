"""Runs the full static analysis pipeline on one saved file.
The file is only read as data, never executed."""
from fastapi import HTTPException

from backend.analyzer.entropy_analyzer import file_entropy
from backend.analyzer.feature_extractor import build_digital_dna, extract_features
from backend.analyzer.imports_analyzer import analyze_imports
from backend.analyzer.pe_parser import parse_pe
from backend.analyzer.section_analyzer import analyze_sections
from backend.analyzer.strings_analyzer import analyze_strings
from backend.analyzer.yara_analyzer import analyze_yara
from backend.intelligence.intent_mapper import map_intent
from backend.intelligence.risk_engine import calculate_risk
from backend.intelligence.timeline_generator import generate_timeline


def run_analysis(path, info):
    """Return (result, features). The features are used to compare samples."""
    pe_info = parse_pe(path)
    sections = analyze_sections(path)
    imports = analyze_imports(path)
    strings = analyze_strings(path)
    if pe_info is None or sections is None or imports is None or strings is None:
        raise HTTPException(status_code=400, detail="Could not read the PE structure of this file.")

    entropy = file_entropy(path)
    yara_result = analyze_yara(path)
    risk = calculate_risk(pe_info, sections, imports, strings, yara_result, entropy)
    intent = map_intent(sections, imports, strings, yara_result)
    timeline = generate_timeline(pe_info, sections, imports, strings, yara_result, intent)
    features = extract_features(pe_info, sections, imports, strings, entropy, info["size_bytes"])
    dna = build_digital_dna(features)

    result = {
        **info,
        "pe": pe_info,
        "file_entropy": entropy,
        "sections": sections,
        "imports": imports,
        "strings": strings,
        "yara": yara_result,
        "risk": risk,
        "intent": intent,
        "timeline": timeline,
        "dna": dna,
        "note": "Headers, sections, imports, strings, YARA, risk, intent, timeline and Digital DNA computed.",
    }
    return result, features