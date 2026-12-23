// WinDbg JS Script: GetOffsets.js
"use strict";

function initializeScript() {
    return [new host.apiVersionSupport(1, 3)];
}

function invokeScript() {
    var Control = host.namespace.Debugger.Utility.Control; 
    
    // 1. ntoskrnl.exe에서 _EPROCESS 구조체 정보 확인
    Control.ExecuteCommand(".reload");
    var tokenOffset = Control.ExecuteCommand("dt nt!_EPROCESS Token").First().split(" ").filter(x => x.includes("+0x"))[0];
    var pidOffset = Control.ExecuteCommand("dt nt!_EPROCESS UniqueProcessId").First().split(" ").filter(x => x.includes("+0x"))[0];
    var linkOffset = Control.ExecuteCommand("dt nt!_EPROCESS ActiveProcessLinks").First().split(" ").filter(x => x.includes("+0x"))[0];

    host.diagnostics.debugLog("--- [CVE-2025-62215 OFFSET REPORT] ---\n");
    host.diagnostics.debugLog("Target OS: " + host.namespace.Debugger.State.PseudoRegisters.nt.Environment.OS.VersionString + "\n");
    host.diagnostics.debugLog("[+] UniqueProcessId Offset : " + pidOffset + "\n");
    host.diagnostics.debugLog("[+] ActiveProcessLinks Offset: " + linkOffset + "\n");
    host.diagnostics.debugLog("[+] Token Offset           : " + tokenOffset + "\n");
    host.diagnostics.debugLog("--------------------------------------\n");
}
