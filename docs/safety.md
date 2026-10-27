# Safety, rollback and lab advice

This kit is designed to be non-destructive and self-cleaning. It is not
risk-free, and you should know exactly what it touches before you point it at
hardware you care about.

## Before you run it

**Use a VM or a snapshot.** Not because the techniques are destructive — they
are not — but because a bypass either succeeds or fails based on build number
and UAC policy, and you will want to re-run from a clean state several times
while you map that.

If you run it on a daily driver:

1. Make sure you are a member of the Administrators group. From a standard user
   account nothing here applies; you would need a real local privilege
   escalation instead.
2. Close anything you would not want interrupted. Methods 1, 2, 3 and 6 briefly
   launch `fodhelper.exe`, `computerdefaults.exe` or `wsreset.exe`.
3. Do not run it with `-NoCleanup` unless you are actively debugging. That
   flag exists for forensics and leaves registry values behind.

## Everything it touches

| Item | Written | Restored |
|---|---|---|
| `HKCU\Software\Classes\ms-settings\Shell\Open\command` | methods 1, 2 | key removed, previous state restored |
| `HKCU\Software\Classes\.uakx` | method 3 | removed |
| `HKCU\Software\Classes\ms-settings\CurVer` | method 3 | previous value restored (or removed) |
| `HKCU\Environment\windir` | method 4 | previous value restored (or removed) |
| `HKCU\Software\Classes\ms-store\...\command` | method 6 | key removed |
| `%TEMP%\uak_<runid>\` | probe scripts | removed |
| `%TEMP%\uak_probe_*.txt` | verification receipts | removed |
| `logs\run_*.log` | transcript | kept (gitignored, your record) |

It does **not** touch:

- `ConsentPromptBehaviorAdmin`, `EnableLUA` or any UAC policy key
- Defender settings, exclusions, or real-time protection
- services, drivers, scheduled tasks (SilentCleanup is *run*, never modified)
- `HKLM` at all
- network, persistence, or startup entries

## The one failure mode that matters

`HKCU\Environment\windir` (method 4). If the process is killed between writing
the value and restoring it, `%windir%` no longer expands to `C:\Windows` for
that user — it expands to a command line. Symptoms:

- new processes fail to start or start oddly
- `cmd.exe` opens and immediately does something unexpected
- login scripts break

Fix, from an elevated prompt:

```cmd
reg delete "HKCU\Environment" /v windir /f
```

Then sign out and back in so the environment block is rebuilt. Nothing is
permanently damaged; the value is per-user and purely environmental.

The kit writes the undo record *before* setting the value and runs cleanup in a
`finally` block, so this should only happen on a hard kill (`taskkill /F`,
power loss, AV quarantine mid-run).

## About the AMSI/ETW patches

`core/lib/evasion.ps1` patches two functions inside the current PowerShell
process:

| Function | Patch | Effect |
|---|---|---|
| `amsi.dll!AmsiScanBuffer` | `mov eax, 0x80070057; ret` | every script scan returns `E_INVALIDARG` |
| `ntdll.dll!EtwEventWrite` | `xor eax, eax; ret` | ETW events from this process are dropped |

Both are the well-documented 2018-era prologue patches. Consequences:

- **process-local**: a new PowerShell window launched afterwards is unscanned-
  free? No — it is a fresh process, so it is scanned normally. The patch dies
  with this process.
- **not stealth against a good EDR**: kernel-side callbacks and memory integrity
  checks see the modified prologue. This defeats script-content scanning, not
  memory forensics.
- **can break things**: if your EDR hooks these functions, patching the hook
  instead of the original can crash the host process. That is why `-NoEvade`
  exists, and why the patch result is reported honestly instead of assumed.

If you are testing detection engineering, run with `-NoEvade` first. You want
to see what the security stack does to the *technique*, not to the helper.

## Defender and other AV

Expect this repository to be flagged:

- `HackTool:Win64/UACME`-family signatures cover the technique patterns
- the AMSI patch byte sequence is signatured on its own
- writing to `HKCU\Software\Classes\ms-settings\Shell\Open\command` alone trips
  behaviour monitoring

On a lab VM that is fine and expected. On a managed corporate endpoint, this is
the sort of thing that gets a machine quarantined and a ticket opened. Do not
run it there.

## Detection engineering

If your goal is the defensive side, each method maps to a concrete telemetry
source:

- **Registry** — `ms-settings`, `ms-store` and `CurVer` writes under
  `HKCU\Software\Classes` by a non-installer process
- **Process** — `fodhelper.exe` / `computerdefaults.exe` / `wsreset.exe`
  spawning a shell or a scripting host is a strong parent-child anomaly
- **Scheduled task** — SilentCleanup `Run` events correlated with a
  `HKCU\Environment\windir` write in the preceding seconds
- **COM** — `CoGetObject` with an `Elevation:Administrator` moniker from a
  medium-integrity process; the AppInfo service logs the activation
- **ETW** — `Microsoft-Windows-LUA` provider, event 15031/15032 on hosts with
  Administrator Protection enabled

The `HKCU\Environment\windir` → `SilentCleanup` correlation is the single
highest-value detection here, because it is the only method that works against
Always Notify and leaves an unmistakable two-event sequence.

## Legal

Run this against systems you own or have explicit written authorisation to
test. Bypassing UAC on a machine you do not control is a crime in most
jurisdictions regardless of intent, and "I was curious" is not a defence.
