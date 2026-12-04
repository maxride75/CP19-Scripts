if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "This script must be run as Administrator. Please re-run with elevated privileges." -ForegroundColor Red
    Exit 1
}

$name = Read-Host -Prompt "Please enter your name"

# 1. Load your approved list and get the computer's actual admins
$ExpectedAdmins = Get-Content "C:\Users\$name\admins.txt"
$ActualAdmins   = (Get-LocalGroupMember -Group "Administrators").Name

# 2. Strip domain/computer prefixes (e.g., "PC\Admin" -> "Admin") so names match cleanly
$CleanActual = $ActualAdmins | ForEach-Object { $_.Split('\')[-1] }

# 3. Compare the two lists
Compare-Object -ReferenceObject $ExpectedAdmins -DifferenceObject $CleanActual
Write-Host "These are the bad admins!"
# 1. Load your list of users (ignoring blank lines)
$currentUser = $env:USERNAME
$ExpectedUsers = Get-Content -Path "C:\Users\$name\users.txt" | Where-Object { $_.Trim() -ne "" }

# 2. Get the usernames currently on the local computer
$LocalUsers = (Get-LocalUser).Name

# 3. Compare the two lists
Write-Host "These are the bad users:"
Compare-Object -ReferenceObject $ExpectedUsers -DifferenceObject $LocalUsers
