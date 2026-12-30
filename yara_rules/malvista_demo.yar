rule MALVISTA_Demo_Marker
{
    meta:
        description = "Harmless test marker used to demonstrate YARA matching in MALVISTA"
        severity = "info"
        category = "Demonstration"
        reference = "Matches only the made-up text MALVISTA-DEMO-TEST-MARKER"
        limitation = "This rule exists for demonstration and detects nothing real"
    strings:
        $marker = "MALVISTA-DEMO-TEST-MARKER" ascii wide
    condition:
        uint16(0) == 0x5A4D and $marker
}

rule MALVISTA_Process_Injection_API_Names
{
    meta:
        description = "File contains the names of three APIs commonly chained together for process injection"
        severity = "medium"
        category = "Process Injection"
        reference = "MITRE ATT&CK T1055 (reference only, not a confirmed technique)"
        limitation = "Debuggers, security tools and some legitimate software also use these APIs"
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule MALVISTA_Run_Key_Persistence_String
{
    meta:
        description = "File contains the registry path used for per-user auto-start programs"
        severity = "low"
        category = "Persistence"
        reference = "MITRE ATT&CK T1547.001 (reference only)"
        limitation = "Many installers and updaters write this key for legitimate reasons"
    strings:
        $run = "CurrentVersion\\Run" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $run
}

rule MALVISTA_Encoded_PowerShell_Command
{
    meta:
        description = "File contains PowerShell together with an encoded-command or hidden-window option"
        severity = "medium"
        category = "Execution"
        reference = "MITRE ATT&CK T1059.001 (reference only)"
        limitation = "Administration tools and scripts use these options legitimately"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc = "-encodedcommand" ascii wide nocase
        $enc2 = " -enc " ascii wide nocase
        $hid = "-windowstyle hidden" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $ps and any of ($enc, $enc2, $hid)
}

rule MALVISTA_UPX_Packer_Markers
{
    meta:
        description = "File contains section names or a signature typical of the UPX packer"
        severity = "low"
        category = "Packing"
        reference = "Packing is a lead for investigation, not proof of malware"
        limitation = "UPX is a legitimate compressor and many harmless programs use it"
    strings:
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
        $s2 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}