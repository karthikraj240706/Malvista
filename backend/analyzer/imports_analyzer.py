"""Reads the PE import table and maps APIs to possible capabilities.
A single API proves nothing. Combinations are stronger hints, and still not proof."""
import pefile

# API name (without the A/W suffix) -> (category, what it may indicate)
CAPABILITIES = {
    "VirtualAllocEx": ("Process Injection", "Allocates memory inside another process."),
    "WriteProcessMemory": ("Process Injection", "Writes data into another process's memory."),
    "CreateRemoteThread": ("Process Injection", "Starts a thread inside another process."),
    "CreateRemoteThreadEx": ("Process Injection", "Starts a thread inside another process."),
    "NtCreateThreadEx": ("Process Injection", "Low-level creation of a thread, possibly in another process."),
    "QueueUserAPC": ("Process Injection", "Queues code to run in a thread; sometimes used for injection."),
    "SetThreadContext": ("Process Injection", "Changes where a thread will resume; used in process hollowing."),
    "NtUnmapViewOfSection": ("Process Injection", "Removes a memory section; used in process hollowing."),
    "RegSetValueEx": ("Persistence", "Writes a registry value, e.g. an auto-start entry."),
    "RegCreateKeyEx": ("Persistence", "Creates a registry key."),
    "CreateService": ("Persistence", "Installs a Windows service."),
    "OpenSCManager": ("Persistence", "Opens the service manager."),
    "URLDownloadToFile": ("Network Communication", "Downloads a file from a URL."),
    "InternetOpen": ("Network Communication", "Starts an internet session."),
    "InternetOpenUrl": ("Network Communication", "Opens a URL."),
    "InternetReadFile": ("Network Communication", "Reads data from an internet connection."),
    "HttpSendRequest": ("Network Communication", "Sends an HTTP request."),
    "WinHttpOpen": ("Network Communication", "Starts an HTTP session."),
    "WSAStartup": ("Network Communication", "Initializes network sockets."),
    "connect": ("Network Communication", "Opens a network socket connection."),
    "CryptUnprotectData": ("Credential Access", "Decrypts protected data (browsers and apps store passwords this way)."),
    "CredEnumerate": ("Credential Access", "Lists stored Windows credentials."),
    "SetWindowsHookEx": ("Credential Access", "Installs a hook; keyloggers use it, and so do many normal apps."),
    "GetAsyncKeyState": ("Credential Access", "Checks key state; possible keystroke capture."),
    "IsDebuggerPresent": ("Anti-Analysis", "Checks whether a debugger is attached."),
    "CheckRemoteDebuggerPresent": ("Anti-Analysis", "Checks whether another process is being debugged."),
    "NtQueryInformationProcess": ("Anti-Analysis", "Can reveal debugger information."),
    "OutputDebugString": ("Anti-Analysis", "Sometimes used in debugger-detection tricks."),
    "DeleteFile": ("File Manipulation", "Deletes files."),
    "SetFileAttributes": ("File Manipulation", "Changes file attributes such as hidden or read-only."),
    "CryptEncrypt": ("Cryptographic / Ransomware", "Encrypts data."),
    "CryptGenKey": ("Cryptographic / Ransomware", "Generates an encryption key."),
    "CryptAcquireContext": ("Cryptographic / Ransomware", "Opens the Windows crypto provider (very common in normal software)."),
    "BCryptEncrypt": ("Cryptographic / Ransomware", "Encrypts data."),
    "AdjustTokenPrivileges": ("Defense Evasion", "Changes the privileges of the process."),
    "NtSetInformationThread": ("Defense Evasion", "Can hide a thread from a debugger."),
}

# Each combination: every group must have at least one API present.
COMBINATIONS = [
    {
        "name": "Classic process injection",
        "groups": [
            ["OpenProcess"],
            ["VirtualAllocEx", "NtAllocateVirtualMemory"],
            ["WriteProcessMemory", "NtWriteVirtualMemory"],
            ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC"],
        ],
        "confidence": "Medium",
        "explanation": "Open another process, allocate memory in it, write into it and start code there. This is the textbook injection sequence, but debuggers and security tools use it too.",
    },
    {
        "name": "Process hollowing pattern",
        "groups": [
            ["CreateProcess"],
            ["NtUnmapViewOfSection", "ZwUnmapViewOfSection"],
            ["WriteProcessMemory"],
            ["SetThreadContext"],
            ["ResumeThread"],
        ],
        "confidence": "Medium",
        "explanation": "Create a process, empty it, replace its memory and resume it. Malware uses this to hide inside a trusted program.",
    },
    {
        "name": "Download and execute",
        "groups": [
            ["URLDownloadToFile", "InternetReadFile", "WinHttpReadData"],
            ["CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec"],
        ],
        "confidence": "Low",
        "explanation": "Can fetch data from the internet and start a program. Many legitimate updaters and installers do exactly this.",
    },
    {
        "name": "Keystroke capture pattern",
        "groups": [
            ["SetWindowsHookEx"],
            ["GetAsyncKeyState", "GetKeyboardState"],
        ],
        "confidence": "Low",
        "explanation": "Hooks plus key-state checks can capture keystrokes. Accessibility tools and games use the same APIs.",
    },
    {
        "name": "Service installation",
        "groups": [["OpenSCManager"], ["CreateService"], ["StartService"]],
        "confidence": "Low",
        "explanation": "Can install and start a Windows service, which is a persistence method. Installers and drivers do this routinely.",
    },
    {
        "name": "File-encryption pattern",
        "groups": [
            ["CryptAcquireContext", "BCryptOpenAlgorithmProvider"],
            ["CryptEncrypt", "BCryptEncrypt"],
            ["FindFirstFile"],
            ["FindNextFile"],
            ["DeleteFile", "MoveFileEx"],
        ],
        "confidence": "Low",
        "explanation": "Walk through files, encrypt data and delete or replace files. Ransomware does this, but so do backup and archive tools.",
    },
]


def _text(raw: bytes) -> str:
    text = raw.decode("ascii", errors="replace")[:100]
    return "".join(c if c.isprintable() else "?" for c in text)


def _variants(name: str) -> set:
    """RegSetValueExW also counts as RegSetValueEx (the A/W suffix is ANSI/Unicode)."""
    names = {name}
    if name.endswith(("A", "W")):
        names.add(name[:-1])
    return names


def find_combinations(imported: set) -> list:
    """Pure function: given a set of imported API names, return the combinations present."""
    found = []
    for combo in COMBINATIONS:
        apis_found = []
        for group in combo["groups"]:
            hit = next((api for api in group if api in imported), None)
            if hit is None:
                break
            apis_found.append(hit)
        else:
            found.append({
                "name": combo["name"],
                "apis_found": apis_found,
                "confidence": combo["confidence"],
                "explanation": combo["explanation"],
            })
    return found


def analyze_imports(path):
    """Return import details, or None if the file cannot be parsed."""
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
    except Exception:
        return None

    try:
        dlls = []
        capabilities = []
        imported = set()
        ordinal_imports = 0
        api_count = 0

        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_name = _text(entry.dll)
            apis = []
            for imp in entry.imports:
                if imp.name is None:
                    ordinal_imports += 1  # imported by number only
                    continue
                api = _text(imp.name)
                apis.append(api)
                variants = _variants(api)
                imported |= variants
                for variant in variants:
                    if variant in CAPABILITIES:
                        category, description = CAPABILITIES[variant]
                        capabilities.append({
                            "api": api,
                            "dll": dll_name,
                            "category": category,
                            "description": description,
                        })
                        break
            api_count += len(apis)
            dlls.append({"name": dll_name, "apis": sorted(apis, key=str.lower)})

        return {
            "dll_count": len(dlls),
            "api_count": api_count,
            "ordinal_imports": ordinal_imports,
            "dlls": dlls,
            "capabilities": capabilities,
            "combinations": find_combinations(imported),
        }
    finally:
        pe.close()