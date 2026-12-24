<#
.SYNOPSIS
    St. Aurelia General Hospital - SAFE attack-behaviour simulation for the SOC lab.

.DESCRIPTION
    Generates Windows Security events that LOOK like an attack chain on a clinical
    workstation, using only harmless built-in commands. No malware, no network
    attacks, no real patient data. All patient records written here are fictional.

    RUN ONLY ON YOUR DEDICATED LAB VM (e.g. NURSE-WS01).
    Never run on a personal, company or production computer.

    Stage  Behaviour                                  Event IDs     MITRE
    1      8 failed logons, then 1 successful         4625, 4624    T1110
    2      Discovery commands                         4688          T1087, T1082
    3      Base64-encoded (harmless) PowerShell       4688          T1059.001
    4      New local account added to Administrators  4720, 4732    T1136.001, T1098
    5      Suspicious scheduled task                  4698          T1053.005
    6      Read of patient-data honeyfile             4663          T1005
    7      Mass rename of dummy files to .locked      4663          T1486 (simulated)
    8      Audit policy briefly disabled/restored     4719          T1562.002

.EXAMPLE
    # PowerShell as Administrator on the lab VM:
    Set-ExecutionPolicy -Scope Process Bypass
    .\Invoke-HospitalAttackSim.ps1
    .\Invoke-HospitalAttackSim.ps1 -Cleanup
#>
#Requires -RunAsAdministrator
param([switch]$Cleanup)

$ErrorActionPreference = 'Continue'
$LabUser   = 'nurse.jones'
$TempAdmin = 'temp.admin'
$TaskName  = 'EHR_Backup_Updater'
$Share     = 'C:\ClinicalShare'
$Honeyfile = Join-Path $Share 'Patient_Records_Export.csv'
$RansomDir = 'C:\LabRansomSim'

function Write-Stage($n, $text) { Write-Host ("[{0}] {1}" -f $n, $text) -ForegroundColor Cyan }

function New-LabPassword {
    $chars = (48..57) + (65..90) + (97..122)
    (-join ($chars | Get-Random -Count 16 | ForEach-Object { [char]$_ })) + '!aA1'
}

if ($Cleanup) {
    Write-Stage 'C' 'Removing lab artefacts'
    net user $TempAdmin /delete 2>$null | Out-Null
    net user $LabUser   /delete 2>$null | Out-Null
    schtasks /delete /tn $TaskName /f 2>$null | Out-Null
    Remove-Item $RansomDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item 'C:\Windows\Temp\ehr_backup_test.txt' -Force -ErrorAction SilentlyContinue
    Write-Host 'Cleanup done. Honeyfile kept on purpose (it is a permanent decoy for detection D07).' -ForegroundColor Green
    return
}

Write-Host "`n=== St. Aurelia SOC lab simulation on $env:COMPUTERNAME - $(Get-Date -Format s) ===`n" -ForegroundColor Yellow

# ---------- Setup: lab user with a random password known only to this script run ----------
$LabPw = New-LabPassword
# New-LocalUser is used instead of "net user": net user asks an interactive Y/N question
# for passwords longer than 14 characters, which hangs non-interactive runs (e.g. Azure Run Command).
$LabSecure = ConvertTo-SecureString $LabPw -AsPlainText -Force
if (-not (Get-LocalUser -Name $LabUser -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $LabUser -Password $LabSecure -Description "SOC lab test user - ward nurse" | Out-Null
} else {
    Set-LocalUser -Name $LabUser -Password $LabSecure
}

# ---------- 1. Brute force then success ----------
# 8 failures stays below the default Windows lockout threshold of 10.
Write-Stage 1 'Brute force: 8 wrong passwords, then the correct one (T1110)'
# "net use" asks for the password again after a failure, which would hang a non-interactive run.
# Input is redirected from NUL and each attempt has a 10-second timeout.
function Invoke-NetUse([string]$NetArgs) {
    $p = Start-Process -FilePath cmd.exe -ArgumentList "/c net use $NetArgs < NUL > NUL 2>&1" -WindowStyle Hidden -PassThru
    if (-not $p.WaitForExit(10000)) { $p.Kill() }
}
Invoke-NetUse '\\127.0.0.1\IPC$ /delete /y'
for ($i = 1; $i -le 8; $i++) {
    Invoke-NetUse "\\127.0.0.1\IPC$ /user:$env:COMPUTERNAME\$LabUser WrongPassword$i"
    Start-Sleep -Milliseconds 700
}
Invoke-NetUse "\\127.0.0.1\IPC$ /user:$env:COMPUTERNAME\$LabUser $LabPw"
Invoke-NetUse '\\127.0.0.1\IPC$ /delete /y'

# ---------- 2. Discovery ----------
Write-Stage 2 'Discovery commands (T1087 / T1082)'
$null | whoami /all     | Out-Null
$null | net user       | Out-Null
$null | net localgroup administrators | Out-Null
$null | ipconfig /all  | Out-Null
$null | systeminfo     | Out-Null

# ---------- 3. Encoded PowerShell (harmless) ----------
Write-Stage 3 'Encoded PowerShell printing a harmless message (T1059.001)'
$benign  = "Write-Output 'St Aurelia SOC lab - benign encoded command test'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($benign))
$null | powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded

# ---------- 4. New local admin ----------
Write-Stage 4 "New local account '$TempAdmin' added to Administrators (T1136.001 / T1098)"
$AdminSecure = ConvertTo-SecureString (New-LabPassword) -AsPlainText -Force
if (-not (Get-LocalUser -Name $TempAdmin -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $TempAdmin -Password $AdminSecure | Out-Null
}
Add-LocalGroupMember -Group Administrators -Member $TempAdmin -ErrorAction SilentlyContinue

# ---------- 5. Scheduled task ----------
Write-Stage 5 "Scheduled task '$TaskName' (T1053.005)"
$null | schtasks /create /tn $TaskName /tr "cmd.exe /c echo lab-test > C:\Windows\Temp\ehr_backup_test.txt" /sc daily /st 23:59 /ru SYSTEM /f | Out-Null

# ---------- 6. Honeyfile with FICTIONAL patients ----------
Write-Stage 6 'Reading the patient-data honeyfile (T1005)'
New-Item -ItemType Directory -Path $Share -Force | Out-Null
if (-not (Test-Path $Honeyfile)) {
@"
PatientID,FullName,DOB,Ward,Diagnosis,MedicareNo
STA-000101,Alex Fictional,1980-02-14,Cardiology,Hypertension,0000-FAKE-0001
STA-000102,Sam Sample,1975-07-30,Oncology,Follow-up,0000-FAKE-0002
STA-000103,Jordan Placeholder,1992-11-05,Emergency,Fracture,0000-FAKE-0003
"@ | Set-Content -Path $Honeyfile -Encoding UTF8
}
$acl  = Get-Acl -Path $Honeyfile -Audit
$rule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', 'ReadData', 'None', 'None', 'Success')
$acl.AddAuditRule($rule)
Set-Acl -Path $Honeyfile -AclObject $acl
Get-Content $Honeyfile | Out-Null
Copy-Item $Honeyfile "$env:TEMP\export_copy.csv" -Force
Remove-Item "$env:TEMP\export_copy.csv" -Force

# ---------- 7. Ransomware-like mass rename (dummy files only) ----------
Write-Stage 7 'Mass rename of 40 dummy files to .locked (T1486 simulated)'
New-Item -ItemType Directory -Path $RansomDir -Force | Out-Null
Remove-Item (Join-Path $RansomDir '*') -Force -ErrorAction SilentlyContinue   # allow re-runs
$dacl  = Get-Acl -Path $RansomDir -Audit
$drule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone', 'Delete, WriteData, CreateFiles', 'ContainerInherit, ObjectInherit', 'None', 'Success')
$dacl.AddAuditRule($drule)
Set-Acl -Path $RansomDir -AclObject $dacl
1..40 | ForEach-Object { "Dummy radiology report $_ - no real data" | Set-Content (Join-Path $RansomDir ("PACS_report_{0:D3}.txt" -f $_)) }
Get-ChildItem $RansomDir -Filter *.txt | ForEach-Object { Rename-Item $_.FullName ($_.Name + '.locked') }
"SIMULATION ONLY - this is a lab ransom-note placeholder." | Set-Content (Join-Path $RansomDir 'README_RESTORE_FILES.txt')

# ---------- 8. Audit policy tampering ----------
Write-Stage 8 'Audit policy disabled then restored (T1562.002)'
$null | auditpol /set /subcategory:"Logon" /failure:disable | Out-Null
Start-Sleep -Seconds 2
$null | auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null

Write-Host "`nSimulation finished at $(Get-Date -Format s). Events reach Sentinel in about 5-15 minutes." -ForegroundColor Green
Write-Host "Run '.\Invoke-HospitalAttackSim.ps1 -Cleanup' when you have finished testing." -ForegroundColor Green
