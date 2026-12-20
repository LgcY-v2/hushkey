# Installs Hushkey for this Windows account. No administrator needed.
#   irm https://github.com/LgcY-v2/hushkey/releases/latest/download/install.ps1 | iex
# Remove it again:  hushkey lock, then delete ~\.hushkey\bin and its entry in your Path.
# The vault stays in ~\.hushkey. Before you delete that folder too, repeat hushkey undo
# until nothing is left to undo, and hushkey export every key you still need (hushkey list).

& {
    param([string]$From = 'https://github.com/LgcY-v2/hushkey/releases/latest/download')
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'

    $bin = Join-Path $HOME '.hushkey\bin'
    $exe = Join-Path $bin 'hushkey.exe'
    $new = Join-Path $bin 'hushkey.new.exe'
    New-Item -ItemType Directory -Force $bin | Out-Null

    Write-Host "`n  Downloading Hushkey ..."
    Invoke-WebRequest "$From/hushkey.exe" -OutFile $new -UseBasicParsing
    $sum = (Invoke-WebRequest "$From/hushkey.exe.sha256" -UseBasicParsing).Content
    if ($sum -is [byte[]]) { $sum = [Text.Encoding]::ASCII.GetString($sum) }
    if ((Get-FileHash $new).Hash -ne $sum.Split()[0]) {
        Remove-Item $new
        throw 'The download does not match its checksum. Nothing was installed.'
    }

    # One that Windows blocks stops here, with the old version still in place.
    $version = & $new --version
    if ($LASTEXITCODE -ne 0) { throw 'The new version does not start on this PC. Nothing was changed.' }

    # The old version's helper would answer the new version. A running program can
    # be renamed but not overwritten.
    $old = $null
    if (Test-Path $exe) {
        # Behind "Locked." it names the programs that lose their connection.
        & $exe lock | Select-Object -Skip 1 | ForEach-Object { Write-Host "  $_" }
        if ($LASTEXITCODE -ne 0) { Write-Host '  The old version still runs. Sign out of Windows once to end it.' }
        $old = Rename-Item $exe "hushkey.old$(Get-Random).exe" -PassThru
    }
    try { Rename-Item $new 'hushkey.exe' }
    catch {
        if ($old) { Rename-Item $old.FullName 'hushkey.exe' }
        throw
    }

    # Reads and writes the raw value, so entries such as %USERPROFILE% stay as they are.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    $path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if ($path.Split(';') -notcontains $bin) {
        $kind = if ($path) { $key.GetValueKind('Path') } else { 'ExpandString' }
        $key.SetValue('Path', ($path.TrimEnd(';') + ";$bin").TrimStart(';'), $kind)
        # Any change through this call tells running programs to read the variables again.
        [Environment]::SetEnvironmentVariable('HUSHKEY_INSTALL', $null, 'User')
    }
    $key.Close()
    if ($env:Path.Split(';') -notcontains $bin) { $env:Path += ";$bin" }

    # One that still runs stays until the next install.
    Get-ChildItem $bin 'hushkey.old*.exe' | Remove-Item -ErrorAction SilentlyContinue

    $size = '{0:N1} MB' -f ((Get-Item $exe).Length / 1MB)
    Write-Host ''
    Write-Host "  $version   one file, $size, checksum ok"
    Write-Host '  It works in this terminal already.'
    Write-Host ''
    Write-Host '  Next:  ' -NoNewline
    Write-Host 'hushkey scan' -ForegroundColor White
    Write-Host ''
} @args
