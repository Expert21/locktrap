# LockTrap

A stateful, absence-triggered screen-lock and intrusion-alert tool for Windows.

LockTrap is a deliberate alternative to a normal auto-timeout. Instead of nagging you
with a lock screen every few minutes of inactivity, it stays out of your way and fires
**at most once per night** — locking the workstation and sending an off-device push
notification the moment someone uses the machine while you're away.

It is a **detection and deterrent tool, not an access-control mechanism.** See
[Threat Model](#threat-model) before deploying it.

---

## What it does

Within a configurable nightly window, LockTrap runs once a minute and walks through
three states:

1. **Detect departure** — once the machine has been idle long enough (tiered by time of
   day), it assumes the owner has left and *arms*.
2. **Watch** — while armed, it watches for any keyboard or mouse input.
3. **Trigger once** — the moment input is detected, it sends a push notification with a
   timestamp, waits a random 60–180 seconds, locks the workstation, then disarms for the
   rest of the night.

The result is three independent confirmations that the machine was touched:

- a **push notification** that leaves the device immediately (timestamped at the moment
  of access, so delivery lag never corrupts the record),
- a **locked screen** you return to (so you know the trap sprang even if you missed the
  push), and
- a **frozen session** — locking closes nothing, so whatever the intruder had open is
  still there when you unlock.

---

## Why it works this way (design notes)

These are the decisions that matter, and the reasoning behind them.

**Polling state machine, not an event hook.** A scheduled task fires the script every
minute. Each run is stateless; all continuity lives in a small `state.json` on disk
(`night`, `departed`, `fired`). This is simple, robust, and survives reboots and missed
runs. The tradeoff is sampling: anything that happens and ends entirely between two runs
can be missed. For the intended threat model (someone *using* the machine, i.e.
generating input across many consecutive minutes) this gap is effectively unreachable.

**Once per night.** A persisted `fired` flag caps the tool at a single activation per
nightly window. This is what separates it from a dumb auto-timeout — it spends its one
interruption precisely when it matters and otherwise leaves you alone. Worst case on a
night you're home: it locks you a single time, which you clear with your password in a
second.

**Tiered arming.** Idle detection uses a looser threshold before your usual departure
time and a tighter one after, so it won't false-lock you while you're still home getting
ready, but arms quickly once you've actually left. Both thresholds are config values.

**Alert before lock.** The push is sent *before* the random lock delay, so the evidence
is off the device and timestamped to the real access moment — not to whenever the lock
finally fires. A delayed push (e.g. phone battery-optimization) still carries the correct
time in its body.

**Random lock delay.** The 60–180s delay decorrelates the lock from any specific action,
so to an unauthorized user it reads as a random system glitch rather than a tripwire.
That keeps the mechanism from being learned and worked around.

---

## Threat Model

**What this defends against:** casual unauthorized *use* of a personal machine you forgot
to lock — the kind of "someone sat down at my desk while I was out" scenario. It is built
to **detect and deter**, and to preserve evidence of access.

**What this is NOT:**

- It is **not access control.** It runs inside your own logged-in session, so anyone with
  knowledge of it can kill the task, edit the script, or delete the state file. The real
  wall is your account password; LockTrap is the motion sensor behind that wall.
- It does **not** survive an attacker who already has your password. Its entire value
  assumes the lock screen is a barrier they cannot pass.
- The local `trap.log` is a convenience record, **not tamper-proof evidence.** The
  authoritative signal is the off-device push.

**Hard prerequisites** (the tool silently does nothing useful without these):

- Your account **must have a password**, and **auto-login must be off** (`netplwiz`), or
  `LockWorkStation` just drops to a screen a reboot walks past.
- **System sleep must be disabled** during the active window
  (`powercfg /change standby-timeout-ac 0`), or the scheduled task is suspended and never
  arms. Display sleep is fine.

---

## Setup

### 1. Files

Place both files in a scripts folder, e.g. `C:\Users\<you>\Scripts\`:

- `Lock-Trap.ps1` — the logic.
- `run-hidden.vbs` — a launcher shim that runs the script with no console flash.

`run-hidden.vbs`:

```vbscript
Set sh = CreateObject("WScript.Shell")
sh.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""C:\Users\<you>\Scripts\Lock-Trap.ps1""", 0, False
```

### 2. Configure the alert channel (secret — do not commit)

LockTrap reads its [ntfy](https://ntfy.sh) topic from an environment variable so the
secret never lives in the script:

```powershell
[Environment]::SetEnvironmentVariable("LOCKTRAP_NTFY_TOPIC", "<your-random-24-char-topic>", "User")
```

Generate a high-entropy topic once:

```powershell
-join ((48..57)+(97..122) | Get-Random -Count 24 | % {[char]$_})
```

> **The topic name is the credential.** ntfy.sh topics are public and unauthenticated —
> anyone who knows the string can read your alerts and publish fakes. Treat it like an
> API key: never commit it, never use a guessable value, never include your name in it.

Then install the ntfy app on your phone and subscribe to that exact topic.

### 3. Register the scheduled task

Run once in an elevated PowerShell:

```powershell
$vbs = "C:\Users\<you>\Scripts\run-hidden.vbs"
$action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "`"$vbs`""

$trigger = New-ScheduledTaskTrigger -AtLogOn
$trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 1)).Repetition

$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName "LockTrap" `
    -Action $action -Trigger $trigger -Settings $settings `
    -RunLevel Limited `
    -Description "Once-per-night absence-triggered lock + alert"
```

Notes on the non-obvious settings:

- **`-RunLevel Limited`** — runs in your interactive session as your normal user.
  `LockWorkStation` only works from the interactive session, so this must *not* be
  elevated/SYSTEM.
- **`-MultipleInstances IgnoreNew`** — Phase 2 sleeps up to 180s during the lock delay;
  this stops the per-minute trigger from spawning overlapping runs that would
  double-alert and race on the state file.
- **No `-RepetitionDuration`** — omitting it means "repeat indefinitely." (Passing
  `[TimeSpan]::MaxValue` is rejected by the Task Scheduler XML schema.)

---

## Configuration

All knobs live at the top of `Lock-Trap.ps1`:

| Setting            | Default | Meaning                                                        |
|--------------------|---------|----------------------------------------------------------------|
| `$BroadStartHour`  | `21`    | Window opens (24h). Tool is inert outside the window.          |
| `$BroadEndHour`    | `7`     | Window closes (exclusive).                                     |
| `$FloorHour/Minute`| `21:50` | After this time, assume the owner has left.                    |
| `$ArmIdleEarly`    | `1800`  | Idle seconds to arm *before* the floor (lenient).              |
| `$ArmIdleLate`     | `300`   | Idle seconds to arm *after* the floor (aggressive).            |
| `$ActiveThreshold` | `45`    | While armed, input within this many seconds = intrusion.       |
| `$MinDelay/$MaxDelay` | `60`/`180` | Random lock delay range (seconds).                       |

The window may cross midnight; nightly grouping pivots at noon so the once-per-night
counter doesn't reset at 00:00.

---

## Testing

Test the full chain without waiting on the clock. Copy the script to `Lock-Trap-TEST.ps1`,
temporarily set the thresholds low (e.g. arm at 30s, delay 5–10s) and widen the window to
cover the current time, clear the state file, then run it in a loop:

```powershell
Remove-Item "$env:LOCALAPPDATA\LockTrap\state.json" -ErrorAction SilentlyContinue
1..20 | ForEach-Object {
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\Lock-Trap-TEST.ps1"
    Start-Sleep 10
}
```

Stop touching the machine until it arms, then move the mouse. Watch the log:

```powershell
Get-Content "$env:LOCALAPPDATA\LockTrap\trap.log" -Wait -Tail 20
```

A successful run logs `ARMED` → `INTRUSION detected` → `ALERT sent` → `LOCKED`, your phone
buzzes, and the screen locks. **Afterward, delete the test script and clear the state file**
so the test doesn't consume the real trap's nightly fire:

```powershell
Remove-Item ".\Lock-Trap-TEST.ps1"
Remove-Item "$env:LOCALAPPDATA\LockTrap\state.json" -ErrorAction SilentlyContinue
```

Realistic delivery check: send a test push while your phone has been locked and untouched
in another room for 20–30 minutes. Battery-optimization (Android Doze / iOS background
limits) can delay pushes exactly when you need them; exempt the ntfy app and enable its
instant-delivery option if real-time alerts matter to you.

---

## Files at runtime

```
Task Scheduler ("LockTrap", every 1 min)
   └─ wscript.exe run-hidden.vbs          # no console flash
        └─ powershell.exe Lock-Trap.ps1   # the logic
             ├─ reads/writes state.json   # persistent state (night/departed/fired)
             ├─ appends trap.log          # local event record
             └─ POSTs to ntfy.sh          # off-device alert -> phone
```

`state.json` and `trap.log` live in `%LOCALAPPDATA%\LockTrap\` and are created on first
run. Neither should be committed — `trap.log` contains real access timestamps.

---

## Limitations

- **Idle is input-based.** Passive activity (e.g. watching a fullscreen video) registers
  as idle and can arm the trap; gaming and active use keep idle at zero and won't.
- **It's a backstop, not a substitute for locking your machine.** `Win+L` on the way out
  is the primary control. LockTrap covers the nights you forget.
- **Push delivery depends on a third-party relay (ntfy.sh).** If you want to remove that
  dependency, ntfy can be self-hosted.

---

## License

MIT. Provided as-is; you are responsible for how you deploy it, including any local laws
governing monitoring of shared devices.
