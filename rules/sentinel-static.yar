/*
  Sentinel Forge starter rules.

  These rules identify static triage characteristics, not malware families.
  A match is supporting evidence and must not be treated as a verdict.
*/

import "pe"

rule Sentinel_Process_Injection_Primitives : behavior process_injection
{
    meta:
        description = "Multiple Windows process-injection API names are present"
        author = "Sentinel Forge"
        severity = 75
        confidence = 70
        attack_id = "T1055"
    strings:
        $api1 = "VirtualAllocEx" ascii wide fullword
        $api2 = "WriteProcessMemory" ascii wide fullword
        $api3 = "CreateRemoteThread" ascii wide fullword
        $api4 = "QueueUserAPC" ascii wide fullword
        $api5 = "NtMapViewOfSection" ascii wide fullword
    condition:
        pe.is_pe and 2 of ($api*)
}

rule Sentinel_WinHTTP_Network_Client : behavior network
{
    meta:
        description = "Multiple WinHTTP client API names are present"
        author = "Sentinel Forge"
        severity = 45
        confidence = 65
        attack_id = "T1071.001"
    strings:
        $api1 = "WinHttpOpen" ascii wide fullword
        $api2 = "WinHttpConnect" ascii wide fullword
        $api3 = "WinHttpOpenRequest" ascii wide fullword
        $api4 = "WinHttpSendRequest" ascii wide fullword
        $api5 = "WinHttpReceiveResponse" ascii wide fullword
    condition:
        pe.is_pe and 2 of ($api*)
}

rule Sentinel_WinINet_Network_Client : behavior network
{
    meta:
        description = "Multiple WinINet client API names are present"
        author = "Sentinel Forge"
        severity = 40
        confidence = 60
        attack_id = "T1071.001"
    strings:
        $api1 = "InternetOpen" ascii wide fullword
        $api2 = "InternetConnect" ascii wide fullword
        $api3 = "HttpOpenRequest" ascii wide fullword
        $api4 = "HttpSendRequest" ascii wide fullword
        $api5 = "InternetReadFile" ascii wide fullword
    condition:
        pe.is_pe and 2 of ($api*)
}

rule Sentinel_PowerShell_Encoded_Command : behavior execution obfuscation
{
    meta:
        description = "PowerShell with an encoded-command option is referenced"
        author = "Sentinel Forge"
        severity = 65
        confidence = 65
        attack_id = "T1059.001"
    strings:
        $powershell = "powershell" ascii wide nocase fullword
        $encoded1 = "-enc " ascii wide nocase
        $encoded2 = "-encodedcommand " ascii wide nocase
        $encoded3 = "-encode " ascii wide nocase
    condition:
        pe.is_pe and $powershell and 1 of ($encoded*)
}

rule Sentinel_RunKey_Persistence_Reference : behavior persistence
{
    meta:
        description = "A Windows Run or RunOnce persistence registry path is referenced"
        author = "Sentinel Forge"
        severity = 55
        confidence = 55
        attack_id = "T1547.001"
    strings:
        $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $run2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
    condition:
        pe.is_pe and any of them
}

rule Sentinel_UPX_Section_Markers : packer
{
    meta:
        description = "UPX section markers are present near the PE headers"
        author = "Sentinel Forge"
        severity = 30
        confidence = 75
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX2" ascii
    condition:
        pe.is_pe and 2 of them in (0..2048)
}
