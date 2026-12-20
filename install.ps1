# Installs Hushkey for this Windows account. No administrator needed.
#   irm https://github.com/LgcY-v2/hushkey/releases/latest/download/install.ps1 | iex
# Remove it again:
#   1. hushkey undo, until nothing is left to undo. It puts the keys back and names each place where it could not.
#   2. hushkey list, and hushkey export NAME for each key that you have nowhere else.
#   3. hushkey lock, then delete ~\.hushkey, which also holds the vault, and the entry
#      ~\.hushkey\bin in your Path.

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
    $version = try { & $new --version } catch { Write-Host "  $($_.Exception.InnerException.Message)" }
    if (-not $version -or $LASTEXITCODE -ne 0) {
        Remove-Item $new -ErrorAction SilentlyContinue
        throw 'The new version does not start on this PC. Nothing was changed.'
    }

    # The old version's helper would answer the new version. A running program can
    # be renamed but not overwritten.
    $old = $null
    if (Test-Path $exe) {
        # Behind "Locked." it names the programs that lose their connection.
        & $exe lock | Select-Object -Skip 1 | ForEach-Object { Write-Host "  $_" }
        if ($LASTEXITCODE -ne 0) {
            Remove-Item $new
            throw "The old version did not close, so nothing was changed. Sign out of Windows, sign in, and try again. If that does not help, delete $exe first."
        }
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
        # This call tells running programs to read the variables again, also when the
        # variable that it deletes was never there.
        [Environment]::SetEnvironmentVariable("HUSHKEY_$(New-Guid)", $null, 'User')
    }
    $key.Close()
    if ($env:Path.Split(';') -notcontains $bin) { $env:Path += ";$bin" }

    # One that still runs stays until the next install.
    Get-ChildItem $bin 'hushkey.old*.exe' | Remove-Item -ErrorAction SilentlyContinue

    $size = '{0:N1} MB' -f ((Get-Item $exe).Length / 1MB)
    Write-Host ''
    Write-Host "  $version   one file, $size, checksum ok"
    $first = (Get-Command hushkey -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if ($first -and $first -ne $exe) {
        Write-Host "  Another hushkey starts first: $first" -ForegroundColor Yellow
        Write-Host '  Put this one in its place, or delete it.'
    } else {
        Write-Host '  It works in this terminal already.'
    }
    Write-Host ''
    Write-Host '  Next:  ' -NoNewline
    Write-Host 'hushkey scan' -ForegroundColor White
    Write-Host ''
} @args
