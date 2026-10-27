# ==================================================================
#  uac-bypass-kit - shared library
#  Logging, environment probing, integrity checks, the verification
#  probe, staged payload helpers and undo bookkeeping.
#  Dot-sourced by engine.ps1.  Requires PowerShell 5.1.
# ==================================================================

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

# ------------------------------------------------------------------
# global state
# ------------------------------------------------------------------
$script:KitRoot   = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$script:LogFile   = $null
$script:RunId     = [guid]::NewGuid().ToString('N').Substring(0,8).ToUpper()
$script:Verbose   = $false
$script:NoCleanup = $false
$script:Undo      = New-Object System.Collections.ArrayList

# ------------------------------------------------------------------
# console output
# ------------------------------------------------------------------
function Initialize-Console {
    # Read-only. No registry writes: this kit must not modify the host
    # just to make its own output pretty.
    try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
}

function Write-C {
    param(
        [Parameter(Position=0)][AllowEmptyString()][string]$Text = '',
        [Parameter(Position=1)][string]$Color = 'Gray',
        [switch]$NoNewline
    )
    try {
        if ($NoNewline) { Write-Host $Text -ForegroundColor $Color -NoNewline }
        else            { Write-Host $Text -ForegroundColor $Color }
    } catch {
        if ($NoNewline) { Write-Output -NoNewline $Text } else { Write-Output $Text }
    }
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $Text -Encoding UTF8 } catch { }
    }
}

function Write-Banner {
    Write-C ''
    Write-C '   ##   ##    ##    #####     ##   ##  ####  ####### ' 'Cyan'
    Write-C '   ##   ##   ####  ##   ##    ##   ##   ##      ##   ' 'Cyan'
    Write-C '   ##   ##  ##  ## ##         #######   ##      ##   ' 'Cyan'
    Write-C '    ## ##  ###### ##   ##    ##   ##   ##      ##   ' 'Cyan'
    Write-C '     ###  ##    ## #####     ##   ##  ####     ##   ' 'Cyan'
    Write-C ''
    Write-C '        UAC Bypass Kit  -  Medium integrity to High' 'DarkGray'
    Write-C '        research / lab / CTF                 v1.0.0' 'DarkGray'
    Write-C ''
}

function Write-Section {
    param([string]$Title)
    Write-C ''
    Write-C ('  ' + ('-' * 66)) 'DarkGray'
    Write-C ("   $Title") 'White'
    Write-C ('  ' + ('-' * 66)) 'DarkGray'
}

function Write-Step {
    param([string]$Text)
    Write-C "      -> $Text" 'DarkGray'
}

function Write-Ok   { param([string]$T) Write-C "   [+] $T" 'Green' }
function Write-Bad  { param([string]$T) Write-C "   [-] $T" 'Red' }
function Write-Warn { param([string]$T) Write-C "   [!] $T" 'Yellow' }
function Write-Info { param([string]$T) Write-C "   [*] $T" 'Cyan' }

# ------------------------------------------------------------------
# log file
# ------------------------------------------------------------------
function Initialize-Log {
    $dir = Join-Path $script:KitRoot 'logs'
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force -ErrorAction SilentlyContinue | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $script:LogFile = Join-Path $dir ("run_{0}_{1}.log" -f $stamp, $script:RunId)
    try {
        Set-Content -LiteralPath $script:LogFile -Encoding UTF8 `
            -Value "# uac-bypass-kit run $($script:RunId)  $(Get-Date -Format 'o')"
    } catch { $script:LogFile = $null }
}

# ------------------------------------------------------------------
# environment probing
# ------------------------------------------------------------------
function Get-OSInfo {
    $build = 0
    try {
        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
                       -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
    } catch {
        try {
            $v = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $build = [int]$v.BuildNumber
        } catch { $build = 0 }
    }

    $ubr = 0
    try {
        $ubr = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
                     -Name UBR -ErrorAction Stop).UBR
    } catch { $ubr = 0 }

    $caption = 'Windows'
    try {
        $caption = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption
    } catch { }

    $display = ''
    try {
        $display = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
                    -Name DisplayVersion -ErrorAction Stop).DisplayVersion
    } catch { }

    [pscustomobject]@{
        Caption = $caption
        Build   = $build
        UBR     = $ubr
        Version = $display
        IsWin11 = ($build -ge 22000)
        Is64Bit = [Environment]::Is64BitOperatingSystem
        IsPS64  = [Environment]::Is64BitProcess
        PSVer   = $PSVersionTable.PSVersion.ToString()
    }
}

function Get-UACPolicy {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    function _v([string]$n, $d) {
        try { (Get-ItemProperty -LiteralPath $key -Name $n -ErrorAction Stop).$n }
        catch { $d }
    }
    [pscustomobject]@{
        EnableLUA                    = _v 'EnableLUA' 1
        ConsentPromptBehaviorAdmin   = _v 'ConsentPromptBehaviorAdmin' 5
        PromptOnSecureDesktop        = _v 'PromptOnSecureDesktop' 1
        FilterAdministratorToken     = _v 'FilterAdministratorToken' 0
        EnableInstallerDetection     = _v 'EnableInstallerDetection' 1
        ValidateAdminCodeSignatures  = _v 'ValidateAdminCodeSignatures' 0
    }
}

function Get-UACLevelName {
    param($Policy)
    switch ([int]$Policy.ConsentPromptBehaviorAdmin) {
        0  { 'Never notify - UAC disabled' }
        1  { 'Prompt for credentials on secure desktop' }
        2  { 'Always Notify - consent on secure desktop' }
        5  { 'Default - consent for non-Windows binaries' }
        default { "Custom ($($Policy.ConsentPromptBehaviorAdmin))" }
    }
}

function Get-IntegrityLevel {
    # 0=low 1=medium 2=high 3=system
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        foreach ($g in $id.Groups) {
            if ($g.Value -like 'S-1-16-*') {
                $n = [int]($g.Value -split '-')[-1]
                if ($n -ge 16384) { return 3 }
                if ($n -ge 12288) { return 2 }
                if ($n -ge 8192)  { return 1 }
                return 0
            }
        }
    } catch { }
    return 1
}

function Get-IntegrityName {
    param([int]$Level)
    switch ($Level) {
        0 { 'Low' }
        1 { 'Medium' }
        2 { 'High' }
        3 { 'System' }
        default { 'Unknown' }
    }
}

function Test-AdminMember {
    <#
        True if the account is in Administrators, even when UAC has turned the
        membership into a deny-only SID.

        Why the naive check is wrong: on a filtered token the Administrators
        SID is present with SE_GROUP_USE_FOR_DENY_ONLY, so WindowsPrincipal
        .IsInRole() correctly reports False *for authorisation purposes*. But
        that same membership is exactly what AppInfo consults when deciding
        whether to allow an autoElevate launch. A bypass harness must test
        membership, not authorisation - otherwise it refuses to run for the
        only user who could ever run it.
    #>
    try {
        # 1. Unfiltered/elevated case: straightforward.
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if ($pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            return $true
        }

        # 2. Filtered case: look at the raw token groups ourselves and treat
        #    deny-only Administrators as a yes. Well-known SIDs only - no
        #    localised group names.
        $adminSid    = 'S-1-5-32-544'    # BUILTIN\Administrators
        $domainAdm   = 'S-1-5-21'        # Domain Admins is a -512 under a domain SID

        foreach ($g in $id.Groups) {
            $v = $g.Value
            if ($v -eq $adminSid) { return $true }
            if ($v -like "$domainAdm-*-512") { return $true }
        }

        # 3. Last resort: ask the local group directly. Cheap and reliable,
        #    but skipped if the cmdlet is unavailable.
        try {
            $me = $id.Name
            $members = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
            foreach ($m in $members) {
                if ($m.Name -eq $me -or $m.SID.Value -eq $id.User.Value) { return $true }
            }
        } catch { }

        return $false
    } catch {
        return $false
    }
}

function Test-IsElevated {
    return ((Get-IntegrityLevel) -ge 2)
}

# ------------------------------------------------------------------
# staging directory + undo stack
# ------------------------------------------------------------------
$script:StageDir = $null

function Get-StageDir {
    if (-not $script:StageDir) {
        $script:StageDir = Join-Path $env:TEMP ("uak_{0}" -f $script:RunId)
        if (-not (Test-Path -LiteralPath $script:StageDir)) {
            New-Item -ItemType Directory -Path $script:StageDir -Force -ErrorAction SilentlyContinue | Out-Null
        }
    }
    return $script:StageDir
}

function Add-Undo {
    param(
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [string]$Description = 'cleanup'
    )
    if ($script:NoCleanup) { return }
    [void]$script:Undo.Add([pscustomobject]@{
        Block       = $Action
        Description = $Description
    })
}

function Remove-RegKeyUndo {
    <#
        Deletes a registry key now and registers an undo that re-deletes it.
        Used on a re-run where a previous invocation may have left the key
        behind (for example after a hard kill).
    #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $cap = $Path
    Add-Undo -Description "delete key $Path" -Action {
        Remove-Item -LiteralPath $cap -Recurse -Force -ErrorAction SilentlyContinue
    }.GetNewClosure()
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
}

function Invoke-Undo {
    param([switch]$Reverse)
    $items = @($script:Undo)
    if ($Reverse) { [array]::Reverse($items) }

    $count = @($items | Where-Object { $_.Description -notlike 'rm-tempdir*' }).Count
    if ($count -eq 0) { return }

    Write-Info "rolling back $count change(s)"
    foreach ($item in $items) {
        try {
            & $item.Block
            Write-Step "undo: $($item.Description)"
        } catch {
            Write-Step "undo failed: $($item.Description)"
        }
    }
    $script:Undo.Clear()
}

# ------------------------------------------------------------------
# verification probe
#
# Every method points its payload at a small script that runs *as the
# elevated process* and records its own integrity level plus a random
# token. A medium-integrity parent cannot write that file from a high
# context, and the file only exists if an auto-elevated binary really
# executed our command. That is the difference between "probably
# worked" and proof.
# ------------------------------------------------------------------
function New-ProbeToken {
    return [guid]::NewGuid().ToString('N').Substring(0,12).ToUpper()
}

function Get-ProbePath {
    param([string]$Token)
    return (Join-Path $env:TEMP ("uak_probe_{0}.txt" -f $Token))
}

function New-ProbeScript {
    param([string]$Token)

    $out = Get-ProbePath -Token $Token
    $outEsc = $out.Replace("'", "''")

    $body = @"
`$ErrorActionPreference = 'SilentlyContinue'
`$id  = [Security.Principal.WindowsIdentity]::GetCurrent()
`$adm = (New-Object Security.Principal.WindowsPrincipal(`$id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
`$lvl = 1
foreach (`$g in `$id.Groups) {
  if (`$g.Value -like 'S-1-16-*') {
    `$n = [int](`$g.Value -split '-')[-1]
    if (`$n -ge 16384) { `$lvl = 3 }
    elseif (`$n -ge 12288) { `$lvl = 2 }
    elseif (`$n -ge 8192) { `$lvl = 1 }
    else { `$lvl = 0 }
  }
}
`$lines = @(
  'token=$Token',
  ('integrity=' + `$lvl),
  ('admin=' + `$adm),
  ('user=' + `$id.Name),
  ('pid=' + `$PID),
  ('when=' + (Get-Date -Format o))
)
`$lines | Set-Content -LiteralPath '$outEsc' -Encoding ASCII
"@

    $path = Join-Path (Get-StageDir) ("probe_{0}.ps1" -f $Token)
    Set-Content -LiteralPath $path -Value $body -Encoding UTF8
    return $path
}

function Test-ProbeResult {
    param([string]$Token)

    $path = Get-ProbePath -Token $Token
    if (-not (Test-Path -LiteralPath $path)) { return $null }

    $data = @{}
    $lines = Get-Content -LiteralPath $path -ErrorAction SilentlyContinue
    foreach ($line in $lines) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $data[$line.Substring(0,$i)] = $line.Substring($i+1) }
    }
    if (-not $data.ContainsKey('token')) { return $null }

    $lvl = 1
    if ($data.ContainsKey('integrity')) {
        try { $lvl = [int]$data['integrity'] } catch { $lvl = 1 }
    }

    [pscustomobject]@{
        Token     = $data['token']
        Integrity = $lvl
        Admin     = ($data['admin'] -eq 'True')
        User      = $data['user']
        Pid       = $data['pid']
    }
}

function Wait-ProbeResult {
    param(
        [string]$Token,
        [int]$TimeoutMs = 15000
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $r = Test-ProbeResult -Token $Token
        if ($r) { return $r }
        Start-Sleep -Milliseconds 250
    }
    return (Test-ProbeResult -Token $Token)
}

function Clear-Probe {
    param([string]$Token)
    $p = Get-ProbePath -Token $Token
    if (Test-Path -LiteralPath $p) {
        Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
    }
}

# ------------------------------------------------------------------
# process helpers
# ------------------------------------------------------------------
function Start-Quiet {
    param(
        [Parameter(Mandatory=$true)][string]$FilePath,
        [string]$Arguments = '',
        [string]$WorkingDirectory = '',
        [switch]$Wait,
        [int]$WaitMs = 20000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = $FilePath
    if ($Arguments) { $psi.Arguments = $Arguments }
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow  = $true
    $psi.WindowStyle     = 'Hidden'

    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
    } catch {
        Write-Step "spawn failed: $($_.Exception.Message)"
        return $null
    }

    if ($Wait) {
        try { [void]$proc.WaitForExit($WaitMs) } catch { }
    }
    return $proc
}

function Stop-Quiet {
    param($Process)
    if (-not $Process) { return }
    try { if (-not $Process.HasExited) { $Process.Kill() } } catch { }
}

function Test-ProcessRunning {
    param([string]$Name)
    try {
        return (@(Get-Process -Name $Name -ErrorAction Stop).Count -gt 0)
    } catch { return $false }
}

function Wait-ProcessGone {
    param([string]$Name, [int]$TimeoutMs = 10000)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (-not (Test-ProcessRunning -Name $Name)) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return (-not (Test-ProcessRunning -Name $Name))
}

# ------------------------------------------------------------------
# result table
# ------------------------------------------------------------------
function Format-ResultTable {
    param([object[]]$Results)

    Write-C ''
    Write-C ('  ' + ('=' * 66)) 'DarkGray'
    Write-C '   RESULTS' 'White'
    Write-C ('  ' + ('=' * 66)) 'DarkGray'
    Write-C ''
    Write-C ("   {0,-3} {1,-28} {2,-9} {3}" -f '#', 'METHOD', 'STATUS', 'DETAIL') 'DarkGray'
    Write-C ('   ' + ('-' * 62)) 'DarkGray'

    $i = 0
    foreach ($r in $Results) {
        $i++
        $color = switch ($r.Status) {
            'SUCCESS' { 'Green' }
            'FAILED'  { 'Red' }
            'SKIPPED' { 'Yellow' }
            'ERROR'   { 'DarkRed' }
            default   { 'Gray' }
        }
        Write-C ("   {0,-3} {1,-28} {2,-9} {3}" -f $i, $r.Name, $r.Status, $r.Detail) $color
    }

    Write-C ''
    $ok   = @($Results | Where-Object { $_.Status -eq 'SUCCESS' }).Count
    $bad  = @($Results | Where-Object { $_.Status -ne 'SUCCESS' }).Count
    $col  = 'Red'
    if ($ok -gt 0) { $col = 'Green' }
    Write-C ("   $ok bypassed, $bad did not.") $col
    Write-C ''
}

function Get-AdminShellPath {
    # Prefer a real 64-bit PowerShell for the elevated follow-up shell
    $p = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $p) { return $p }
    return 'powershell.exe'
}
