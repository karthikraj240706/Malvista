"""Static scan of an HTML page's text. The page is never rendered and no script is run."""
import base64
import binascii
import re

from backend.analyzer.triage_common import finding

GROUP_CAPS = {"Scripting": 30, "Hidden content": 15, "Obfuscation": 20, "Forms and redirects": 15, "Downloads": 25}

WINDOWS_OBJECTS = ["activexobject", "wscript.shell", "scripting.filesystemobject", "shell.application", "adodb.stream"]
DYNAMIC_FUNCTIONS = ["eval(", "unescape(", "atob(", "string.fromcharcode", "new function("]
HIDDEN_RE = re.compile(r"""(?:width|height)\s*=\s*["']?0(?:px)?(?![0-9])|display\s*:\s*none|visibility\s*:\s*hidden""", re.I)


def _clip(text, limit=120):
    text = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _blob_is_executable(blob):
    chunk = blob[: (min(len(blob), 400) // 4) * 4]
    try:
        return base64.b64decode(chunk)[:2] == b"MZ"
    except (binascii.Error, ValueError):
        return False


def analyze_html(text):
    low = text.lower()
    bodies = re.findall(r"<script\b[^>]*>(.*?)</script>", text, re.S | re.I)
    script = "\n".join(bodies)[:2_000_000]
    script_low = script.lower()

    external_scripts = re.findall(r"""<script\b[^>]*\bsrc\s*=\s*["']?(https?://[^"'\s>]+)""", text, re.I)
    iframes = re.findall(r"<iframe\b[^>]*>", text, re.I)
    hidden = [tag for tag in iframes if HIDDEN_RE.search(tag)]
    has_password = re.search(r"""<input\b[^>]*\btype\s*=\s*["']?password""", text, re.I) is not None
    form_actions = re.findall(r"""<form\b[^>]*\baction\s*=\s*["']?(https?://[^"'\s>]+)""", text, re.I)
    redirects = []
    for tag in re.findall(r"""<meta\b[^>]*http-equiv\s*=\s*["']?refresh[^>]*>""", text, re.I):
        target = re.search(r"""url\s*=\s*["']?(https?://[^"'\s>]+)""", tag, re.I)
        if target:
            redirects.append(target.group(1))
    urls = list(dict.fromkeys(re.findall(r"""https?://[^\s"'<>)\\]+""", text)))[:50]
    hex_escapes = len(re.findall(r"\\x[0-9a-fA-F]{2}", script))
    blobs = re.findall(r"[A-Za-z0-9+/=]{300,}", script)
    longest_line = max((len(line) for line in script.splitlines()), default=0)
    exe_links = re.findall(
        r"""href\s*=\s*["']([^"']*\.(?:exe|msi|scr|bat|cmd|ps1|vbs|jar|hta|lnk))["']""", text, re.I
    )

    facts = {
        "script_tags": len(re.findall(r"<script\b", low)),
        "external_scripts": external_scripts[:20],
        "inline_script_chars": len(script),
        "iframes": len(iframes),
        "hidden_iframes": len(hidden),
        "password_fields": has_password,
        "form_actions": form_actions[:10],
        "redirects": redirects[:10],
        "urls": urls,
    }

    findings = []
    windows_objects = [name for name in WINDOWS_OBJECTS if name in low]
    if windows_objects:
        findings.append(finding(
            "Scripting", "Windows scripting objects", 25, windows_objects,
            "These objects let a script run programs or write files. They work in HTML applications and old browsers.",
        ))
    dynamic = [name for name in DYNAMIC_FUNCTIONS if name in script_low]
    if dynamic:
        findings.append(finding(
            "Scripting", "Dynamic code functions (eval, unescape, atob and similar)", 8, dynamic,
            "These functions decode or run text as code, which is how scripts hide what they do. Ordinary scripts use them too.",
        ))
    if hidden:
        findings.append(finding(
            "Hidden content", "Hidden iframe", 12, [_clip(tag) for tag in hidden[:5]],
            "An invisible frame can load another page without the visitor noticing.",
        ))
    if has_password and form_actions:
        findings.append(finding(
            "Forms and redirects", "Password form that posts to another site", 10, form_actions[:3],
            "Phishing pages send typed passwords to a full web address. Some legitimate sites do this too.",
        ))
    if redirects:
        findings.append(finding(
            "Forms and redirects", "Automatic redirect to another site", 5, redirects[:3],
            "A meta refresh can send the visitor somewhere else as soon as the page loads.",
        ))
    if hex_escapes > 30:
        findings.append(finding(
            "Obfuscation", "Hex-escaped script content", 8, [f"{hex_escapes} \\x escapes in scripts"],
            "Writing text as hex escapes hides it from a quick read.",
        ))
    if blobs:
        findings.append(finding(
            "Obfuscation", "Large encoded data blob in a script", 8,
            [f"{len(blobs)} blob(s), the longest is {max(len(b) for b in blobs)} characters"],
            "Long encoded strings can hide a second stage of code or an embedded file.",
        ))
    if longest_line > 5000:
        findings.append(finding(
            "Obfuscation", "Very long script line", 6, [f"Longest script line: {longest_line} characters"],
            "Packed or minified code often sits on one huge line. Legitimate libraries do this too.",
        ))
    if any(_blob_is_executable(b) for b in blobs[:5]):
        findings.append(finding(
            "Downloads", "Embedded data decodes to a Windows executable", 20,
            ["A base64 blob decodes to data that starts with MZ"],
            "A page that carries a program inside its own code can drop it onto the computer.",
        ))
    if "createobjecturl" in script_low and "blob(" in script_low:
        findings.append(finding(
            "Downloads", "Builds a file in the browser (HTML smuggling pattern)", 12,
            ["Uses Blob and createObjectURL together"],
            "HTML smuggling builds a file inside the browser so that nothing downloads from the network. Legitimate download pages use these functions too.",
        ))
    if exe_links:
        findings.append(finding(
            "Downloads", "Links to downloadable programs or scripts", 6, [_clip(link) for link in exe_links[:5]],
            "The page links directly to a program or script file.",
        ))
    return {"facts": facts, "findings": findings}