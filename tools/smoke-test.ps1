# Load-only smoke test. Defines everything, executes no bypass, touches no registry.
param([string]$Root = '')

$ErrorActionPreference = 'Stop'

if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$kit = Join-Path $Root 'core'

. (Join-Path $kit 'lib\common.ps1')
. (Join-Path $kit 'lib\evasion.ps1')
. (Join-Path $kit 'methods\bypasses.ps1')

Write-Host "modules loaded"

$tbl = Get-MethodTable
Write-Host ("methods          : {0}" -f $tbl.Count)
foreach ($m in $tbl) { Write-Host ("   - {0,-18} {1}" -f $m.Id, $m.Name) }

$os = Get-OSInfo
Write-Host ("os build         : {0} (win11={1})" -f $os.Build, $os.IsWin11)

$uac = Get-UACPolicy
Write-Host ("consent mode     : {0}" -f (Get-UACLevelName $uac))

Write-Host ("integrity        : {0}" -f (Get-IntegrityName (Get-IntegrityLevel)))
Write-Host ("admin member     : {0}" -f (Test-AdminMember))

$probe = New-ProbeScript -Token 'TESTTOKEN123'
Write-Host ("probe script     : {0}" -f $probe)
Write-Host ("exists           : {0}" -f (Test-Path -LiteralPath $probe))

$cmd = New-ProbeCommand -ProbeScript $probe
Write-Host ("payload command  : {0}" -f $cmd)

# --- confirm the probe script itself parses ---------------------------------
$e = $null; $t = $null
[System.Management.Automation.Language.Parser]::ParseFile($probe, [ref]$t, [ref]$e) | Out-Null
Write-Host ("probe parses     : {0}" -f ($e.Count -eq 0))
if ($e.Count -gt 0) { $e | ForEach-Object { Write-Host ("   {0}" -f $_.Message) } }

# --- applicability matrix ---------------------------------------------------
# Local copy of engine.ps1's gate so this test stands alone.
function Test-MethodGate {
    param($M, $Env)
    if ($Env.OS.Build -lt $M.MinBuild) { return "needs build $($M.MinBuild)+" }
    if ($M.MaxBuild -ne 0 -and $Env.OS.Build -gt $M.MaxBuild) { return "fixed after $($M.MaxBuild)" }
    if ($M.NeedsAdminGroup -and -not $Env.IsAdmin) { return 'user is not an administrator' }
    if (([int]$Env.UAC.ConsentPromptBehaviorAdmin -eq 2) -and -not $M.AlwaysNotifyOk) {
        return 'Always Notify blocks this class'
    }
    return ''
}

$envObj = [pscustomobject]@{
    OS  = $os
    UAC = $uac
    Level = (Get-IntegrityLevel)
    IsAdmin = (Test-AdminMember)
}
Write-Host ""
Write-Host "applicability:"
foreach ($m in $tbl) {
    $why = Test-MethodGate -M $m -Env $envObj
    Write-Host ("   {0,-18} {1}" -f $m.Id, $(if ($why) { 'skip: ' + $why } else { 'applicable' }))
}

# --- hotkey helper compiles? ------------------------------------------------
try {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace UakUiT {
    public static class W {
        [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    }
}
'@ -ReferencedAssemblies 'System.Windows.Forms' -ErrorAction Stop
    Write-Host ""
    Write-Host ("hotkey helper    : compiles (hwnd={0})" -f [UakUiT.W]::GetConsoleWindow())
} catch {
    Write-Host ("hotkey helper    : FAILED - {0}" -f $_.Exception.Message)
}

# --- COM helper compiles? ---------------------------------------------------
try {
    $ok = Initialize-ComHelper
    Write-Host ("com helper       : {0}" -f $(if ($ok) { 'compiles' } else { 'FAILED' }))
} catch {
    Write-Host ("com helper       : FAILED - {0}" -f $_.Exception.Message)
}

# --- evasion helper compiles? (no patch applied) ----------------------------
try {
    $r = Initialize-EvasionNative
    Write-Host ("evasion native   : {0}" -f $(if ($r) { 'compiles' } else { 'FAILED' }))
} catch {
    Write-Host ("evasion native   : FAILED - {0}" -f $_.Exception.Message)
}

# --- clean up the probe script we made --------------------------------------
if ($script:StageDir -and (Test-Path -LiteralPath $script:StageDir)) {
    Remove-Item -LiteralPath $script:StageDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "staging removed"
}

Write-Host ""
Write-Host "SMOKE TEST COMPLETE"
