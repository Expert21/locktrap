#Requires -Version 5.1

# ----------------- CONFIG -----------------
$BroadStartHour = 21        # 9pm  : window opens
$BroadEndHour = 7         # 7am  : window closes (exclusive)
$FloorHour = 21; $FloorMinute = 50   # after 9:50pm => assume you've left
$ArmIdleEarly = 1800                  # before 9:50pm: 30 min idle to arm
$ArmIdleLate = 300                   # after 9:50pm: 5 min idle to arm
$NtfyTopic = $env:LOCKTRAP_NTFY_TOPIC
if ([string]::IsNullOrEmpty($NtfyTopic)) { Write-Log "No ntfy topic set"; exit } # Your Ntfy Topic should be treated like a token
$MinDelay = 60; $MaxDelay = 180       # Delay before locking (seconds)

$StateDir = Join-Path $env:LOCALAPPDATA "LockTrap"
$StateFile = Join-Path $StateDir "state.json"
$LogFile = Join-Path $StateDir "trap.log"
# ------------------------------------------

# Load native Windows API functions
if (-not ("IdleTime" -as [type])) {
    Add-Type @"
    using System;
    using System.Runtime.InteropServices;

    public static class IdleTime {
        [StructLayout(LayoutKind.Sequential)]
        struct LASTINPUTINFO { 
            public uint cbSize; 
            public uint dwTime; 
        }

        [DllImport("user32.dll")] 
        static extern bool GetLastInputInfo(ref LASTINPUTINFO p);

        [DllImport("kernel32.dll")] 
        static extern uint GetTickCount();

        [DllImport("user32.dll")] 
        public static extern bool LockWorkStation();

        public static uint Seconds() {
            LASTINPUTINFO i = new LASTINPUTINFO();
            i.cbSize = (uint)Marshal.SizeOf(i);
            if (!GetLastInputInfo(ref i)) return 0;
            return (GetTickCount() - i.dwTime) / 1000;
        }
    }
"@
}

if (-not (Test-Path $StateDir)) { 
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null 
}

function Write-Log($m) { 
    "$(Get-Date -f 'yyyy-MM-dd HH:mm:ss')  $m" | Add-Content $LogFile 
}

function Get-State { 
    if (Test-Path $StateFile) { 
        try { 
            $parsed = Get-Content $StateFile -Raw | ConvertFrom-Json 
            if ($null -ne $parsed) { return $parsed }
        }
        catch {} 
    }
    return [pscustomobject]@{ night = ""; departed = $false; fired = $false; lastCheck = "" } 
}

function Save-State($s) { 
    $s | ConvertTo-Json | Set-Content $StateFile 
}

function Night-Key([datetime]$t) { 
    if ($t.Hour -lt 12) { 
        return $t.AddDays(-1).ToString('yyyy-MM-dd') 
    } 
    return $t.ToString('yyyy-MM-dd') 
}

function In-Broad([datetime]$t) { 
    return ($t.Hour -ge $BroadStartHour -or $t.Hour -lt $BroadEndHour) 
}

function Send-Alert($msg) {
    try {
        Invoke-RestMethod -Uri "https://ntfy.sh/$NtfyTopic" -Method Post -Body $msg `
            -Headers @{ Title = "PC ACCESSED"; Priority = "urgent"; Tags = "warning,lock" } -TimeoutSec 10 | Out-Null
        Write-Log "ALERT sent"
    }
    catch { 
        Write-Log "ALERT failed: $_" 
    }
}

# ---------------- MAIN ----------------
$now = Get-Date
if (-not (In-Broad $now)) { exit }

$night = Night-Key $now
$s = Get-State

# Reset state if it's a new night
if ($s.night -ne $night) { 
    $s = [pscustomobject]@{ night = $night; departed = $false; fired = $false; lastCheck = "" }
    Save-State $s 
}

# If the trap has already fired tonight, exit
if ($s.fired) { exit }

$idle = [IdleTime]::Seconds()

# Phase 1: detect that you've left (Arming)
if (-not $s.departed) {
    $pastFloor = ($now.Hour -gt $FloorHour) -or
    ($now.Hour -eq $FloorHour -and $now.Minute -ge $FloorMinute) -or
    ($now.Hour -lt 12)
                 
    $threshold = if ($pastFloor) { $ArmIdleLate } else { $ArmIdleEarly }
    
    if ($idle -ge $threshold) {
        $s.departed = $true
        # Record the time we armed as the first check time to prevent false alarms
        $s.lastCheck = $now.ToString('o')
        Save-State $s
        Write-Log "ARMED (idle ${idle}s >= ${threshold}s, pastFloor=$pastFloor)"
    }
    exit
}

# Phase 2: armed — watch for anyone using it (Detection)
$lastInputTime = $now.AddSeconds(-$idle)

if (-not [string]::IsNullOrEmpty($s.lastCheck)) {
    $lastCheckTime = [datetime]$s.lastCheck
    
    # Check if there was input anytime after the arming moment
    if ($lastInputTime -gt $lastCheckTime) {
        $hit = $lastInputTime.ToString('yyyy-MM-dd HH:mm:ss')
        Write-Log "INTRUSION detected (last input at $hit, idle ${idle}s)"
        Send-Alert "Your PC was accessed at $hit while you were away."
        
        $delay = Get-Random -Minimum $MinDelay -Maximum ($MaxDelay + 1)
        # Stealth Design: The random delay makes the lockout appear uncorrelated with any specific 
        # action, presenting itself as a system glitch or random hiccup rather than an active trap.
        if ($delay -gt 0) {
            Start-Sleep -Seconds $delay
        }
        
        if (In-Broad (Get-Date)) {
            [IdleTime]::LockWorkStation() | Out-Null
            Write-Log "LOCKED after ${delay}s"
        }
        $s.fired = $true
        Save-State $s
    }
}
exit
