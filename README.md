# uac-bypass-kit

A UAC bypass test harness for Windows 10/11. Both targets below have to be true
for a bypass to be meaningful:

- you are logged in as a member of the local **Administrators** group
- UAC gives you a **filtered (medium integrity)** token

From that state this kit runs six independent techniques, one at a time, and
only reports `SUCCESS` when the elevated side actually calls back with proof.
That distinction matters: most public PoCs print "done" after spawning a
process and cannot tell you whether anything was elevated at all.

```
   ##   ##    ##    #####     ##   ##  ####  #######
   ##   ##   ####  ##   ##    ##   ##   ##      ##
   ##   ##  ##  ## ##         #######   ##      ##
    ## ##  ###### ##   ##    ##   ##   ##      ##
     ###  ##    ## #####     ##   ##  ####     ##
```

---

## What it actually does

1. Reports the host build, UAC policy, current integrity level and whether the
   account is in the Administrators group.
2. Applies two **process-local** memory patches (AMSI + ETW) so the dynamic C#
   compilation and the registry work are not scanned on the way through.
3. Runs each applicable technique in order, stopping at the first success.
4. Verifies by execution, not by assumption — see below.
5. Rolls back every registry value, environment variable and staged file it
   touched, plus removes probe receipts.

Nothing is installed, no service is created, nothing persists after the window
closes.

### The verification probe

A UAC bypass that "returns" proves nothing. The kit therefore does this:

- writes a tiny PowerShell script to `%TEMP%`
- points the hijacked command at that script, launched through the
  auto-elevated component
- the script runs **as the elevated process**, reads its own integrity level,
  and writes a receipt containing a random 12-hex token plus `integrity=N`
- the medium-integrity parent waits for that receipt

The parent cannot forge a High integrity receipt, and the receipt can only
exist if a trusted auto-elevating binary really executed the command. If no
receipt arrives within the timeout, the method is `FAILED` — no false
positives, ever.

`-TestProbe` exercises the probe on its own at the current integrity level, so
you can see it report `Medium` before you trust it to report `High`.

---

## Requirements

| | |
|---|---|
| OS | Windows 10 1607+ / Windows 11 (tested against 24H2/25H2 behaviour notes) |
| PowerShell | 5.1 (in-box). No modules to install. |
| Privilege | Administrators group, non-elevated session |
| Disk | nothing beyond `logs/` and a temp staging folder |

The kit does **not** work as a standard user. UAC is not a security boundary,
but medium→high still requires an admin token to begin with. A standard user
needs an actual local privilege escalation, which is a different problem.

### What this cannot do — and why

A frequent expectation is "I'm a normal user, I have no admin password, this
should still get me an admin shell." It cannot, and the reason is structural
rather than a missing technique:

| | precondition | result |
|---|---|---|
| **UAC bypass** (this kit) | you are already an admin, holding a filtered medium token | medium → high, no click |
| **Local privilege escalation** | you are a standard user | user → admin |

Every method here rides on an `autoElevate` binary being launched through the
AppInfo service. AppInfo inspects the *caller's token*:

- **admin token, even filtered** → `autoElevate` grants high integrity silently.
  This is the bug being abused.
- **standard user token** → AppInfo reads `ConsentPromptBehaviorUser` (default
  `1`) and demands **credentials**, not consent.

`autoElevate` in a manifest skips the *consent* dialog for administrators. It
has never skipped *authentication* for non-administrators — those are separate
checks in different code paths.

The credential prompt is drawn by `consent.exe`, running as SYSTEM on the
Winlogon secure desktop. No `HKCU` write, environment variable or COM moniker
reaches that desktop, which is precisely why it is the one part of UAC that
behaves like a real boundary.

From a standard user account the honest options are a genuine LPE (vulnerable
driver, `AlwaysInstallElevated`, unquoted service path, writable service
binary, `SeImpersonate` + potato family, or credentials recoverable from
`Winlogon` / unattend files). That is a separate toolkit; nothing in this
repository pretends to cover it.

### Admin membership detection

One subtlety the kit gets right: on a filtered token the `Administrators` SID
is present but marked deny-only, so `WindowsPrincipal.IsInRole(Administrator)`
correctly returns **False** *for authorisation*. A naive harness would therefore
refuse to run for the exact user who needs it.

`Test-AdminMember` inspects the raw token groups and treats `S-1-5-32-544` /
domain `-512` as membership regardless of the deny-only flag, with
`Get-LocalGroupMember` as a fallback. That is the test AppInfo effectively
performs, so it is the test the harness must perform too.

---

## Usage

```cmd
UAC-Bypass-Kit.bat
```

Then, optionally:

```cmd
UAC-Bypass-Kit.bat -List                 :: show methods + applicability, change nothing
UAC-Bypass-Kit.bat -DryRun               :: full preflight, execute nothing
UAC-Bypass-Kit.bat -Method cmstplua      :: run one method by id
UAC-Bypass-Kit.bat -Method curver,silentcleanup
UAC-Bypass-Kit.bat -All                  :: try every method, even after a success
UAC-Bypass-Kit.bat -Force                :: run even when preflight fails
UAC-Bypass-Kit.bat -NoCleanup            :: keep artifacts (forensics / debugging)
UAC-Bypass-Kit.bat -NoEvade              :: skip the AMSI/ETW patches
UAC-Bypass-Kit.bat -Verbose              :: per-step detail
UAC-Bypass-Kit.bat -TestProbe            :: sanity-check the verification probe
UAC-Bypass-Kit.bat -Quiet                :: do not pause at the end
```

Method ids: `fodhelper`, `computerdefaults`, `curver`, `silentcleanup`,
`cmstplua`, `msstore`.

### Hiding the window

While it runs, the console can be tucked away:

| Hotkey | Action |
|---|---|
| `Ctrl+Shift+H` | hide the console |
| `Ctrl+Shift+U` | bring it back |

This is cosmetic only — the process keeps running either way, and the full
transcript is always written to `logs\`.

---

## Methods

| # | Method | Class | Build | Always Notify |
|---|---|---|---|---|
| 1 | `FODHELPER-MS-SETTINGS` | registry verb hijack | 10240+ | no |
| 2 | `COMPUTERDEFAULTS-MS-SETTINGS` | registry verb hijack | 17134+ | no |
| 3 | `MS-SETTINGS-CURVER-REDIRECT` | ProgID redirect | 10240+ | no |
| 4 | `SILENTCLEANUP-WINDIR` | scheduled task + env expansion | 9600+ | **yes** |
| 5 | `CMSTPLUA-ICMLUAUTIL` | auto-elevated COM object | 7600+ | **yes** |
| 6 | `MSSTORE-WSRESET-PROTOCOL` | protocol handler hijack | 17763+ | no |

`docs/methods.md` has the exact keys, the theory, the artefacts each one
leaves behind and how a defender would spot it.

None of these are CVE exploits. They are **design** weaknesses — auto-elevation
plus a user-writable resolution path — which is exactly why they survive
patching cycles. The COM method (`cmstplua`) and the SilentCleanup task are the
two most durable across modern builds; the registry-verb family is the one
Defender's behaviour monitoring watches most closely.

---

## Output

```
  ------------------------------------------------------------------
   RESULTS
  ------------------------------------------------------------------

   #   METHOD                       STATUS    DETAIL
   ------------------------------------------------------------------
   1   FODHELPER-MS-SETTINGS        FAILED    no elevated callback
   2   COMPUTERDEFAULTS-MS-SETTINGS SKIPPED   needs build 17134+
   3   MS-SETTINGS-CURVER-REDIRECT  SUCCESS   High integrity confirmed (pid 4812)
   4   SILENTCLEANUP-WINDIR         SKIPPED   bypass achieved

   1 bypassed, 3 did not.
```

Exit codes: `0` success, `1` nothing worked, `2` preflight refused, `3` error.

---

## Safety notes for your own machine

Read `docs/safety.md` before running this on hardware you care about.

- Run inside a VM or a disposable snapshot. The techniques are non-destructive
  by design, but a failed rollback of `HKCU\Environment\windir` leaves a value
  that makes `%windir%` resolve to a command, which breaks a lot of things
  until you delete it.
- The kit never disables Defender, never adds exclusions, never touches
  `ConsentPromptBehaviorAdmin`. Bypass ≠ disabling UAC.
- `-NoCleanup` is for forensics. Do not leave that state on a daily driver.
- Defender will flag this repository. That is expected for anything that
  compiles AMSI patches and pokes autoelevate keys.

---

## Repository layout

```
uac-bypass-kit/
├─ UAC-Bypass-Kit.bat        launcher (finds 64-bit PowerShell)
├─ core/
│  ├─ engine.ps1             orchestration, preflight, results
│  ├─ lib/
│  │  ├─ common.ps1          logging, env probing, probe, undo stack
│  │  └─ evasion.ps1         AMSI/ETW process-local patches
│  └─ methods/
│     └─ bypasses.ps1        the six techniques + applicability table
├─ docs/
│  ├─ methods.md             per-method technical writeup
│  └─ safety.md              rollback, failure modes, lab advice
└─ logs/                     run transcripts (gitignored)
```

---

## Why publish it

The AutoElevate surface is documented, unpatched in large part, and still
shipped on current builds. Tutorials that stop at "spawn calc and look at the
UAC shield" teach the wrong lesson, because they cannot distinguish an
elevated child from a silently ignored command. The probe pattern here — prove
the integrity transition with a receipt written by the elevated side — is the
part worth copying into your own tooling, whatever you are testing.

## License

MIT. See `LICENSE`.
