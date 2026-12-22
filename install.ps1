<#
.SYNOPSIS
  GhidraMCP-Pro installer for Windows: installs or updates everything needed to use Ghidra from
  Claude Code (or another MCP client). Run it again at any time to update.

.DESCRIPTION
    1. Ghidra: an existing install is reused (looked for in GHIDRA_TOOLS_DIR, %USERPROFILE%\tools,
       C:\, C:\tools, Program Files). If missing, it is downloaded from the official GitHub release
       (checked against the SHA-256 in the release notes). A folder other than %USERPROFILE%\tools
       is saved as the user variable GHIDRA_TOOLS_DIR.
    2. A JDK of the version that Ghidra needs (an existing one, else Eclipse Temurin via winget),
       pinned in Ghidra's support\launch.properties (JAVA_HOME_OVERRIDE).
    3. The MCP server and launcher (ghidra-mcp, ghidra-ctl) in their own Python environment
       <McpDir>\ghidra-mcp (Python 3.10+ via winget if missing). Their launchers are copied to
       %USERPROFILE%\.local\bin, which is added to the user PATH.
    4. The GhidraMCP-Pro Ghidra extension (ghidra-ctl install-extension).
    5. Claude Code, if installed: the user-scope MCP server entry, the hooks (SessionStart, Stop,
       SessionEnd) in %USERPROFILE%\.claude\settings.json, and a section in
       %USERPROFILE%\.claude\CLAUDE.md that tells Claude how to use the tools.
  The files come from a GitHub release of GhidraMCP-Pro (default: the latest), or from a local
  folder with the same files (-Bundle).

  Windows can't replace a running program. Before updating the MCP server it lists the running
  ghidra-mcp / ghidra-ctl (every open Claude Code session runs ghidra-mcp.exe) and offers Retry,
  Stop the MCP servers, or Cancel; what a normal console can't stop (a Claude Code session run as
  administrator) it offers to stop as administrator (UAC prompt). Before replacing the extension it
  offers to close (save, then exit) a running Ghidra of that version, Retry, or Skip.

  Exit codes: 0 done (or up to date) | 1 error | 2 you declined the Ghidra download |
  3 -Check: something to install or update.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File install.ps1
  powershell -ExecutionPolicy Bypass -File install.ps1 -ToolsDir D:\tools -Yes
  powershell -ExecutionPolicy Bypass -File install.ps1 -Bundle .\release-files -Name ghidra
  powershell -ExecutionPolicy Bypass -File install.ps1 -Check
#>
param(
    [string]$Ghidra = '',       # Ghidra version (default: the newest one the release has a plugin for)
    [string]$ToolsDir = '',     # where to install Ghidra if missing (<ToolsDir>\ghidra_<ver>_PUBLIC); asked when empty
    [string]$McpDir = '',       # where to install the MCP server (<McpDir>\ghidra-mcp) the first time; asked when empty
    [string]$Release = 'latest',# GitHub release to install from
    [string]$Bundle = '',       # install from a local folder with the release files instead
    [string]$Name = 'ghidra',   # MCP server name in Claude Code
    [switch]$NoClaude,          # leave Claude Code alone (no MCP entry, hooks or CLAUDE.md section)
    [switch]$NoHooks,
    [switch]$NoClaudeMd,
    [switch]$GhidraOnly,        # only Ghidra and its JDK
    [switch]$Yes,               # don't ask: download Ghidra when missing, use the default folders
    [switch]$Check              # change nothing; list what is missing or outdated (exit 3)
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'      # Invoke-WebRequest in 5.1 is very slow with the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if ($Name -notmatch '^[A-Za-z0-9_-]+$') { throw "-Name: letters, digits, - and _ only" }

$repo         = if ($env:GHIDRA_MCP_PRO_REPO) { $env:GHIDRA_MCP_PRO_REPO } else { 'cyberponk/GhidraMCP-Pro' }
$defaultTools = Join-Path $env:USERPROFILE 'tools'            # ghidra-ctl's default parent folder
$binDir       = Join-Path $env:USERPROFILE '.local\bin'
$ctl          = Join-Path $binDir 'ghidra-ctl.exe'
$claudeDir    = Join-Path $env:USERPROFILE '.claude'
$interactive  = -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
$todo         = New-Object System.Collections.Generic.List[string]
$routerDirs   = @()                                            # Python environments of the MCP server (lock check)
$utf8         = New-Object Text.UTF8Encoding $false

function Step([string]$msg) { Write-Host "== $msg" -ForegroundColor Cyan }
function Need([string]$what) { $todo.Add($what); Write-Host "  needed: $what" }
function Invoke-Native {
    # runs a program and returns its output lines; stderr is merged in without becoming an error
    # (under 'Stop', 5.1 turns any native stderr line into a terminating error). Exit code: $LASTEXITCODE.
    param([string]$exe, [string[]]$arguments)
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { & $exe @arguments 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $eap }
}
function Ask-YesNo([string]$question, [int]$default = 0) {
    # $default: 0 = Yes, 1 = No. Without a console (or with -Yes) the default is the answer.
    if ($Yes -or -not $interactive) { return $default -eq 0 }
    $c = [System.Management.Automation.Host.ChoiceDescription[]]@('&Yes', '&No')
    return $Host.UI.PromptForChoice('', $question, $c, $default) -eq 0
}
function Read-Folder([string]$question, [string]$default) {
    Write-Host "  $question"
    $answer = Read-Host "  Folder [$default] (Enter keeps it)"
    if ($answer.Trim()) { return $answer.Trim().Trim('"') }
    return $default
}
function Get-FullPath([string]$p) {
    # relative paths start at PowerShell's current location (not the process's working folder,
    # which [IO.Path]::GetFullPath would use); the path need not exist
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath([Environment]::ExpandEnvironmentVariables($p))
}
function Get-Sha256([IO.Stream]$stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '') } finally { $sha.Dispose() }
}
function Get-LauncherVenv([string]$exe) {
    # the Python environment a pip launcher (ghidra-ctl.exe) runs: the "#!" line appended to the .exe
    # names <venv>\Scripts\python.exe
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($exe))   # one char per byte
    $m = [regex]::Matches($text, '#!"?((?:[A-Za-z]:|\\\\)[^"\r\n]*?\\pythonw?\.exe)"?\r?\n')
    if (-not $m.Count) { return $null }
    $venv = Split-Path (Split-Path $m[$m.Count - 1].Groups[1].Value -Parent) -Parent
    if (Test-Path -LiteralPath (Join-Path $venv 'pyvenv.cfg')) { return $venv }
    return $null
}
function Get-VenvVersion([string]$venv) {
    # the ghidra-mcp-router version installed in a Python environment ('' when broken or missing)
    $py = Join-Path $venv 'Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $py)) { return '' }
    $v = (Invoke-Native $py '-c', "import importlib.metadata as m; print(m.version('ghidra-mcp-router'))") -join ''
    if ($LASTEXITCODE -ne 0) { return '' }
    return $v.Trim()
}
function Add-UserPath([string]$dir) {
    # adds $dir to the user PATH, keeping its registry type (REG_EXPAND_SZ: SetEnvironmentVariable
    # would save it as REG_SZ and break %VAR% entries)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $raw = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $parts = @($raw -split ';' | Where-Object { $_ })
        foreach ($p in $parts) { if ([Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') -ieq $dir.TrimEnd('\')) { return } }
        $key.SetValue('Path', (($parts + $dir) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally { $key.Close() }
    # tell Windows the environment changed (SetEnvironmentVariable broadcasts it), so new consoles see it
    [Environment]::SetEnvironmentVariable('GHIDRA_MCP_PATH_REFRESH', '1', 'User')
    [Environment]::SetEnvironmentVariable('GHIDRA_MCP_PATH_REFRESH', $null, 'User')
    Write-Host "  added $dir to the user PATH (new consoles)"
}
function Test-ExtensionLocked([string]$dir) {
    # GhidraMCP-Pro 1.0.0, installed from an administrator console, left the extension folder with a
    # private ACL (SYSTEM, Administrators, OWNER RIGHTS): the user's own Ghidra can't read it
    if (-not [IO.Directory]::Exists($dir)) { return $false }
    try {
        [void][IO.Directory]::GetFileSystemEntries($dir)
        $acl = Get-Acl -LiteralPath $dir
        $others = @(($acl.Sddl -replace '^.*?D:', '') -split '\)' | Where-Object { $_ -match ';;;' -and $_ -notmatch ';;;(SY|BA|OW)$' })
        return ($acl.AreAccessRulesProtected -and -not $others.Count)
    } catch { return $true }
}
function Repair-ExtensionAccess([string]$dir) {
    # gives the folder the permissions of its parent again; asks for administrator rights if needed
    try { Invoke-Native icacls $dir, '/reset', '/T', '/C', '/Q' | Out-Null } catch { }
    if ((Test-ExtensionLocked $dir) -and $interactive) {
        Write-Host "  This user has no access to $dir (it was installed as administrator)." -ForegroundColor Yellow
        if (Ask-YesNo "  Restore its permissions as administrator? (Windows asks for the rights)" 0) {
            try { Start-Process icacls.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "`"$dir`" /reset /T /C /Q" }
            catch { Write-Warning "administrator rights not granted ($($_.Exception.Message))" }
        }
    }
    if (Test-ExtensionLocked $dir) { throw "no access to $dir; run this in an administrator console, then rerun: icacls `"$dir`" /reset /T" }
    Write-Host "  restored the permissions of $dir"
}
function Get-RouterProcess {
    # running programs of the MCP server: ghidra-mcp.exe / ghidra-ctl.exe in ~\.local\bin, anything
    # from its Python environments ($routerDirs), and the python processes they start. A process that
    # runs as administrator (Claude Code started elevated) hides its path and command line from a
    # normal PowerShell: one with the program name counts then too.
    $parts = @($routerDirs | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' })
    $exes = @((Join-Path $binDir 'ghidra-mcp.exe'), $ctl)
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $path = [string]$_.ExecutablePath
        $cmd  = ([string]$_.CommandLine) -replace '/', '\'
        (-not $path -and ('ghidra-mcp.exe', 'ghidra-ctl.exe') -contains $_.Name) -or
        ($exes -contains $path) -or
        (@($parts | Where-Object { $path.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                                    $cmd.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) -or
        (@($exes | Where-Object { $cmd.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0)
    })
}
function Invoke-RouterElevated([string[]]$copies = @()) {
    # As administrator (UAC prompt): end every ghidra-mcp.exe (the MCP servers; /T takes their python
    # child along), then replace the launchers: $copies = source, target, source, target...
    # ghidra-ctl is left alone (a hook may be saving). $true when that worked.
    $list = @($copies | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ', '
    $body = @"
`$procs = @(Get-CimInstance Win32_Process -Filter "Name = 'ghidra-mcp.exe'")
foreach (`$x in `$procs) { & taskkill.exe /PID `$x.ProcessId /T /F 2>&1 | Out-Null }
if (`$procs.Count) { Start-Sleep -Seconds 2 }
`$copies = @($list)
`$ok = `$true
for (`$i = 0; `$i + 1 -lt `$copies.Count; `$i += 2) {
    try {
        if (Test-Path -LiteralPath `$copies[`$i + 1]) { Remove-Item -LiteralPath `$copies[`$i + 1] -Force -ErrorAction Stop }
        Copy-Item -LiteralPath `$copies[`$i] -Destination `$copies[`$i + 1] -Force -ErrorAction Stop
    } catch { `$ok = `$false }
}
if (@(Get-CimInstance Win32_Process -Filter "Name = 'ghidra-mcp.exe'").Count) { `$ok = `$false }
if (`$ok) { exit 0 } else { exit 1 }
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
    try {
        $p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden `
            -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc
        return ($p.ExitCode -eq 0)
    } catch {
        Write-Warning "administrator rights not granted ($($_.Exception.Message))"
        return $false
    }
}
function Copy-Launcher([string]$exeName) {
    # ~\.local\bin\<exeName> from the MCP server's environment. A launcher that a running session holds
    # (or one running as administrator, which a normal PowerShell can neither see nor stop) can't be
    # replaced: then ask to stop the MCP servers and replace it as administrator.
    $src = Join-Path $routerTarget "Scripts\$exeName"; $dst = Join-Path $binDir $exeName
    try { Copy-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop; return } catch { $err = $_.Exception.Message }
    Write-Host ""
    Write-Host "  can't replace ${dst}: $err" -ForegroundColor Yellow
    Write-Host "  An MCP server is still running from it, maybe in a Claude Code session started as"
    Write-Host "  administrator. As administrator, this script can stop the ghidra-mcp processes (each"
    Write-Host "  session gets its server back with /mcp; Ghidra keeps running) and replace the launchers."
    if (-not $interactive) { throw "$dst is in use; close every Claude Code session (also ones run as administrator), then rerun" }
    $c = [System.Management.Automation.Host.ChoiceDescription[]]@(
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Stop as administrator', 'Windows asks for administrator rights (UAC), then the MCP servers are stopped and the launchers replaced'),
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Cancel', 'Leave the old launcher; close the sessions and rerun later'))
    if ($Host.UI.PromptForChoice('', '  Replace the launchers:', $c, 0) -ne 0) { throw "launcher update cancelled ($dst in use)" }
    $all = @(foreach ($n in 'ghidra-mcp.exe', 'ghidra-ctl.exe') { (Join-Path $routerTarget "Scripts\$n"), (Join-Path $binDir $n) })
    if (-not (Invoke-RouterElevated $all) -or
        (Get-FileHash -LiteralPath $src).Hash -ne (Get-FileHash -LiteralPath $dst).Hash) {
        throw "couldn't replace $dst as administrator; close every Claude Code session, then rerun"
    }
    Write-Host "  stopped the MCP servers and replaced the launchers as administrator"
}
function Wait-RouterIdle {
    # Windows can't replace a program that is running: pip would stop halfway and leave the
    # environment half updated. Every open Claude Code session runs ghidra-mcp.exe.
    while ($true) {
        $procs = Get-RouterProcess
        if (-not $procs.Count) { return }
        $ids = @($procs | ForEach-Object { $_.ProcessId })
        $top = @($procs | Where-Object { $ids -notcontains $_.ParentProcessId })      # not their child processes
        $servers = @($top | Where-Object { $_.Name -ieq 'ghidra-mcp.exe' -or ([string]$_.CommandLine) -match 'ghidra-mcp\.exe' })
        Write-Host ""
        Write-Host "  ghidra-mcp / ghidra-ctl are running, and Windows can't replace a running program:" -ForegroundColor Yellow
        foreach ($p in $top) {
            $cmd = ([string]$p.CommandLine).Trim()
            if (-not $cmd) { $cmd = $p.Name }
            if ($cmd.Length -gt 110) { $cmd = $cmd.Substring(0, 107) + '...' }
            Write-Host "    PID $($p.ProcessId): $cmd"
        }
        Write-Host "  ghidra-mcp is the MCP server of an open Claude Code session; ghidra-ctl may be a hook"
        Write-Host "  saving or closing Ghidra (wait for it). Close those Claude Code sessions and choose Retry,"
        Write-Host "  or Stop the MCP servers (each session gets its server back with /mcp; Ghidra keeps running)."
        if (-not $interactive) { throw "ghidra-mcp / ghidra-ctl are running (PID $($ids -join ', ')); close the Claude Code sessions, then rerun" }
        $c = New-Object 'System.Collections.Generic.List[System.Management.Automation.Host.ChoiceDescription]'
        $c.Add((New-Object System.Management.Automation.Host.ChoiceDescription '&Retry', 'Check again (after closing the sessions, or once ghidra-ctl is done)'))
        if ($servers.Count) { $c.Add((New-Object System.Management.Automation.Host.ChoiceDescription '&Stop the MCP servers', "End the $($servers.Count) ghidra-mcp process(es) now")) }
        $c.Add((New-Object System.Management.Automation.Host.ChoiceDescription '&Cancel', 'Leave ghidra-mcp / ghidra-ctl as they are'))
        $opts = $c.ToArray()
        $pick = $opts[$Host.UI.PromptForChoice('', '  Update ghidra-mcp / ghidra-ctl:', $opts, 0)].Label
        if ($pick -eq '&Cancel') { throw "update cancelled (ghidra-mcp / ghidra-ctl still running)" }
        if ($pick -like '&Stop*') {
            foreach ($p in $servers) { Invoke-Native taskkill '/PID', "$($p.ProcessId)", '/T', '/F' | ForEach-Object { "  $_" } }
            Start-Sleep -Seconds 2
            # processes of a session run as administrator can't be ended from here: ask for the rights
            $sids = @($servers | ForEach-Object { $_.ProcessId })
            $left = @(Get-RouterProcess | Where-Object { $sids -contains $_.ProcessId })
            if ($left.Count) {
                Write-Host "  $($left.Count) process(es) could not be stopped (run as administrator?): PID $(@($left | ForEach-Object { $_.ProcessId }) -join ', ')" -ForegroundColor Yellow
                if (Ask-YesNo "  Stop them as administrator? (Windows asks for the rights)" 0) {
                    if (Invoke-RouterElevated) { Write-Host "  stopped as administrator" }
                }
            }
        }
    }
}
function Get-Python {
    # py.exe with Python 3.10+, installed with winget if missing; $null in -Check mode when missing
    $py = (Get-Command py -ErrorAction SilentlyContinue).Source
    if ($py -and ((Invoke-Native $py '-3', '-c', 'import sys; print(sys.version_info >= (3, 10))') -join '') -match 'True') { return $py }
    if ($Check) { return $null }
    Write-Host "  installing Python 3.12 (winget)"
    Invoke-Native winget 'install', '-e', '--id', 'Python.Python.3.12', '--accept-source-agreements', '--accept-package-agreements' | ForEach-Object { "  $_" }
    $py = Join-Path $env:WINDIR 'py.exe'
    if (-not (Test-Path $py)) { $py = Join-Path $env:LOCALAPPDATA 'Programs\Python\Launcher\py.exe' }
    if (-not (Test-Path $py)) { throw "Python installed, but the py launcher was not found; open a new PowerShell and rerun" }
    return $py
}
function ConvertTo-VersionKey([string]$v) {
    # the first four numbers in $v as a [version] (missing ones are 0)
    $n = @($v -split '[^0-9]+' | Where-Object { $_ } | Select-Object -First 4)
    while ($n.Count -lt 4) { $n += '0' }
    return [version]($n -join '.')
}
function Sort-ByVersion($items, [scriptblock]$key) {
    # sorts $items by the version string $key returns for each
    $items | Sort-Object { ConvertTo-VersionKey (& $key $_) }
}
function Write-Utf8([string]$path, [string]$text) { [IO.File]::WriteAllText($path, $text, $utf8) }
function Get-GhidraSettingsRoot {
    # Ghidra's settings folder, found as Ghidra finds it: -Dapplication.settingsdir (which ghidra-ctl
    # sets from GHIDRA_APP_SETTINGS_DIR), then XDG_CONFIG_HOME, then %APPDATA%\ghidra. A folder given
    # by either of the first two holds "<user>-ghidra" instead of "ghidra" when it is outside the
    # home folder.
    $base = if ($env:GHIDRA_APP_SETTINGS_DIR) { $env:GHIDRA_APP_SETTINGS_DIR } else { $env:XDG_CONFIG_HOME }
    if (-not $base) { return (Join-Path $env:APPDATA 'ghidra') }
    $b = (Get-FullPath $base).TrimEnd('\'); $h = (Get-FullPath $env:USERPROFILE).TrimEnd('\')
    if ($b -ieq $h -or $b.StartsWith("$h\", [StringComparison]::OrdinalIgnoreCase)) { return (Join-Path $b 'ghidra') }
    $user = (($env:USERNAME -replace ' ', '') -split '[\\/]')[-1]
    return (Join-Path $b "$user-ghidra")
}

# 1. Release files -------------------------------------------------------------------------------
$work = Join-Path $env:TEMP ("ghidramcp-pro-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
try {
$rel = $null
# run from a folder that holds the release files (downloaded, or copied for an offline install): use them
if (-not $Bundle -and $PSScriptRoot -and (Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'GhidraMCP-Pro-*-ghidra*.zip' -ErrorAction SilentlyContinue)) {
    $Bundle = $PSScriptRoot
}
if ($Bundle) {
    $Bundle = Get-FullPath $Bundle
    Step "release files in $Bundle"
    if (-not (Test-Path -LiteralPath $Bundle -PathType Container)) { throw "not a folder: $Bundle" }
} else {
    $api = if ($env:GHIDRA_MCP_PRO_RELEASE_URL) { $env:GHIDRA_MCP_PRO_RELEASE_URL }
           elseif ($Release -eq 'latest') { "https://api.github.com/repos/$repo/releases/latest" }
           else { "https://api.github.com/repos/$repo/releases/tags/$Release" }
    Step "release $Release of $repo"
    try {
        $rel = Invoke-RestMethod $api -Headers @{ 'User-Agent' = 'GhidraMCP-Pro-install' }
    } catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        if ($code -eq 404) {
            Write-Host "  error: $repo has no release '$Release' on GitHub. Install from a folder with the release files instead: -Bundle <folder>" -ForegroundColor Red
        } else {
            Write-Host "  error: can't read $api ($($_.Exception.Message)). Offline? Install from a folder with the release files instead: -Bundle <folder>" -ForegroundColor Red
        }
        exit 1
    }
    Write-Host "  $($rel.tag_name)"
    $Bundle = Join-Path $work 'release'
    New-Item -ItemType Directory -Force -Path $Bundle | Out-Null
}
$assetNames = if ($rel) { @($rel.assets | ForEach-Object { $_.name }) } else { @(Get-ChildItem -LiteralPath $Bundle -File | ForEach-Object { $_.Name }) }
function Get-Asset([string]$pattern) {
    # downloads the newest release asset whose name matches $pattern (regex) into $Bundle
    if (-not $rel) { return }
    $n = Sort-ByVersion @($assetNames | Where-Object { $_ -match "^$pattern$" }) { param($x) $x } | Select-Object -Last 1
    if (-not $n -or (Test-Path -LiteralPath (Join-Path $Bundle $n))) { return }
    $a = $rel.assets | Where-Object { $_.name -eq $n } | Select-Object -First 1
    Invoke-WebRequest $a.browser_download_url -OutFile (Join-Path $Bundle $n) -UseBasicParsing
}
Get-Asset 'SHA256SUMS\.txt'
Get-Asset 'ghidra_mcp_router-.*-py3-none-any\.whl'
Get-Asset 'claude-md-section\.md'
$available = @(Sort-ByVersion @($assetNames | Where-Object { $_ -match '^GhidraMCP-Pro-.*-ghidra(.+)\.zip$' } |
               ForEach-Object { [regex]::Match($_, '-ghidra(.+)\.zip$').Groups[1].Value } | Select-Object -Unique) { param($x) $x })
if (-not $available.Count) { throw "no GhidraMCP-Pro plugin build in the release files" }
if (-not $Ghidra) { $Ghidra = $available[-1] }
elseif ($available -notcontains $Ghidra) { throw "no plugin for Ghidra $Ghidra in this release (has: $($available -join ', '))" }
Get-Asset ("GhidraMCP-Pro-.*-ghidra" + [regex]::Escape($Ghidra) + "\.zip")
$wheel  = Sort-ByVersion @(Get-ChildItem -LiteralPath $Bundle -Filter 'ghidra_mcp_router-*-py3-none-any.whl') { param($f) ($f.Name -split '-')[1] } | Select-Object -Last 1
$plugin = Sort-ByVersion @(Get-ChildItem -LiteralPath $Bundle -Filter "GhidraMCP-Pro-*-ghidra$Ghidra.zip") { param($f) $f.Name } | Select-Object -Last 1
if (-not $wheel -and -not $GhidraOnly) { throw "no ghidra_mcp_router wheel in the release files" }
if (-not $plugin) { throw "no plugin build for Ghidra $Ghidra in the release files" }
$sums = Join-Path $Bundle 'SHA256SUMS.txt'
if (Test-Path -LiteralPath $sums) {
    foreach ($f in @(@($wheel, $plugin) | Where-Object { $_ })) {
        $line = Select-String -LiteralPath $sums -SimpleMatch " $($f.Name)" | Select-Object -First 1
        if (-not $line) { Write-Warning "$($f.Name) is not listed in SHA256SUMS.txt"; continue }
        if ((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne ($line.Line -split '\s+')[0]) {
            throw "$($f.Name): SHA-256 mismatch"
        }
    }
} elseif (-not $rel) { Write-Host "  note: no SHA256SUMS.txt in $Bundle; files not verified" }
$wheelVer = if ($wheel) { ($wheel.Name -split '-')[1] } else { '' }
$ghName = "ghidra_${Ghidra}_PUBLIC"
$settingsDir = Join-Path (Get-GhidraSettingsRoot) $ghName       # Ghidra writes it on its first start
Write-Host "  Ghidra ${Ghidra}: $($plugin.Name)$(if ($wheel) { ", $($wheel.Name)" })"

# The MCP server installed now: its launcher names its Python environment --------------------------
$routerVenv = Get-LauncherVenv $ctl
$routerVer = ''
if ($routerVenv) { $routerVer = Get-VenvVersion $routerVenv; $routerDirs += $routerVenv }

# 2. Ghidra --------------------------------------------------------------------------------------
Step "Ghidra $Ghidra"
$userTools = [Environment]::GetEnvironmentVariable('GHIDRA_TOOLS_DIR', 'User')
$candidates = @($ToolsDir, $env:GHIDRA_TOOLS_DIR, $userTools, $defaultTools, 'C:\', 'C:\tools', $env:ProgramFiles) |
              Where-Object { $_ } | Select-Object -Unique
$ghidraDir = $null
foreach ($parent in $candidates) {
    $p = Join-Path $parent $ghName
    if (Test-Path (Join-Path $p 'ghidraRun.bat')) { $ghidraDir = $p; break }
}
$parent = Get-FullPath $(if ($ToolsDir) { $ToolsDir } else { $defaultTools })     # where a missing Ghidra goes
if ($ghidraDir) {
    Write-Host "  installed: $ghidraDir"
} elseif ($Check) {
    Need "Ghidra $Ghidra into $parent (not found in: $($candidates -join ', '))"
} else {
    Write-Host "  Ghidra $Ghidra is not installed (looked for $ghName in: $($candidates -join ', '))."
    $grel = Invoke-RestMethod "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags/Ghidra_${Ghidra}_build" -Headers @{ 'User-Agent' = 'GhidraMCP-Pro-install' }
    $asset = $grel.assets | Where-Object { $_.name -like "${ghName}_*.zip" } | Select-Object -First 1
    if (-not $asset) { throw "no $ghName zip in the GitHub release Ghidra_${Ghidra}_build" }
    if ($grel.body -notmatch 'SHA-256:\s*`?([0-9a-fA-F]{64})') { throw "no SHA-256 in the release notes of Ghidra_${Ghidra}_build" }
    $want = $Matches[1]
    $mb = [int]($asset.size / 1MB)
    if (-not $Yes) {
        if (-not $interactive) { throw "Ghidra $Ghidra is missing and there is no console to ask; rerun with -Yes [-ToolsDir <folder>]" }
        if (-not (Ask-YesNo "  Download Ghidra $Ghidra ($mb MB) from GitHub and install it?" 0)) {
            Write-Host "  Ghidra not installed (declined)"; exit 2
        }
        if (-not $ToolsDir) { $parent = Get-FullPath (Read-Folder "Install folder: Ghidra goes into <folder>\$ghName." $parent) }
    }
    $ghidraDir = Join-Path $parent $ghName
    if (Test-Path -LiteralPath $ghidraDir) { throw "$ghidraDir exists but has no ghidraRun.bat; move it away or pick another folder" }
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    try {
        $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($parent))
        $freeMb = [int]($drive.AvailableFreeSpace / 1MB)
        if ($freeMb -lt $mb * 3) { throw "not enough space on $($drive.Name): $freeMb MB free, about $($mb * 3) MB needed" }
    } catch [ArgumentException] { }       # UNC path: no drive letter to check
    $zip = Join-Path $work $asset.name
    Write-Host "  downloading $($asset.name) ($mb MB)"
    Invoke-WebRequest $asset.browser_download_url -OutFile $zip -UseBasicParsing
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $want) { throw "SHA-256 mismatch for $($asset.name); download deleted" }
    Write-Host "  SHA-256 ok; extracting to $parent"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $parent)     # the zip holds ghidra_<ver>_PUBLIC\
    Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path (Join-Path $ghidraDir 'ghidraRun.bat'))) { throw "ghidraRun.bat not found in $ghidraDir after extracting" }
    Write-Host "  installed: $ghidraDir"
}
$tools = if ($ghidraDir) { Split-Path $ghidraDir -Parent } else { $null }

# GHIDRA_TOOLS_DIR: ghidra-ctl looks for every Ghidra version in one parent folder (default ~\tools)
$wantTools = $null
if ($ghidraDir) {
    $wantTools = if ($tools -ne $defaultTools) { $tools } else { $null }
    if ($Check) {
        if ($userTools -ne $wantTools) { Need "user variable GHIDRA_TOOLS_DIR = $(if ($wantTools) { $wantTools } else { '(none)' })" }
    } elseif ($wantTools) {
        if ($userTools -ne $wantTools) { [Environment]::SetEnvironmentVariable('GHIDRA_TOOLS_DIR', $wantTools, 'User'); Write-Host "  GHIDRA_TOOLS_DIR (user) = $wantTools" }
    } elseif ($userTools) {
        [Environment]::SetEnvironmentVariable('GHIDRA_TOOLS_DIR', $null, 'User')
        Write-Host "  removed the user variable GHIDRA_TOOLS_DIR ($userTools): Ghidra is in $defaultTools"
    }
    if ($wantTools) { $env:GHIDRA_TOOLS_DIR = $wantTools } else { Remove-Item Env:GHIDRA_TOOLS_DIR -ErrorAction SilentlyContinue }
}

# 3. JDK -----------------------------------------------------------------------------------------
$jdk = $null
if ($ghidraDir) {
    $appProps = [IO.File]::ReadAllText((Join-Path $ghidraDir 'Ghidra\application.properties'))
    $jdkMajor = if ($appProps -match '(?m)^application\.java\.min=(\d+)') { [int]$Matches[1] } else { 21 }
    function Test-Jdk([string]$dir) {
        # a JDK folder with java.exe and javac.exe whose "release" file says JAVA_VERSION="<major>..."
        if (-not $dir -or -not (Test-Path (Join-Path $dir 'bin\javac.exe')) -or -not (Test-Path (Join-Path $dir 'bin\java.exe'))) { return $false }
        $relFile = Join-Path $dir 'release'
        if (-not (Test-Path $relFile)) { return $false }
        return [bool](Select-String -LiteralPath $relFile -Pattern "^JAVA_VERSION=`"$jdkMajor[.`"]" -Quiet)
    }
    function Find-Jdk {
        if (Test-Jdk $env:JAVA_HOME) { return $env:JAVA_HOME }
        foreach ($root in "$env:ProgramFiles\Eclipse Adoptium", "$env:ProgramFiles\Microsoft", "$env:ProgramFiles\Java", $tools, $defaultTools) {
            if (-not $root) { continue }
            $d = Get-ChildItem -LiteralPath $root -Directory -Filter "jdk-$jdkMajor*" -ErrorAction SilentlyContinue |
                 Where-Object { Test-Jdk $_.FullName } | Sort-Object Name -Descending | Select-Object -First 1
            if ($d) { return $d.FullName }
        }
        return $null
    }
    $lp = Join-Path $ghidraDir 'support\launch.properties'
    $text = [IO.File]::ReadAllText($lp)
    $cur = if ($text -match '(?m)^JAVA_HOME_OVERRIDE=(.*?)\r?$') { $Matches[1].Trim() } else { '' }
    $jdk = if ($cur -and (Test-Jdk $cur)) { $cur } else { Find-Jdk }
    if ($Check) {
        if (-not $jdk) { Need "JDK $jdkMajor (Eclipse Temurin)" }
        elseif ($cur -ne $jdk) { Need "JAVA_HOME_OVERRIDE=$jdk in $lp" }
    } else {
        Step "JDK $jdkMajor"
        if (-not $jdk) {
            Write-Host "  installing Eclipse Temurin $jdkMajor JDK (winget; Windows may ask for admin rights)"
            Invoke-Native winget 'install', '-e', '--id', "EclipseAdoptium.Temurin.$jdkMajor.JDK", '--accept-source-agreements', '--accept-package-agreements' | ForEach-Object { "  $_" }
            $jdk = Find-Jdk
            if (-not $jdk) { throw "JDK $jdkMajor not found after winget install (look for it with: winget search Temurin)" }
        }
        Write-Host "  $jdk"
        # Ghidra started in the background can't ask for a JDK, so pin it in launch.properties
        if ($cur -eq $jdk) {
            Write-Host "  JAVA_HOME_OVERRIDE already set"
        } else {
            $jdkFwd = $jdk -replace '\\', '/'
            if ($text -match '(?m)^JAVA_HOME_OVERRIDE=') { $text = [regex]::Replace($text, '(?m)^JAVA_HOME_OVERRIDE=.*?(\r?)$', "JAVA_HOME_OVERRIDE=$jdkFwd`$1") }
            else { $text = $text.TrimEnd() + "`r`nJAVA_HOME_OVERRIDE=$jdkFwd`r`n" }
            Write-Utf8 $lp $text
            Write-Host "  JAVA_HOME_OVERRIDE=$jdkFwd"
        }
        # First start: the user agreement (and tips) dialogs would block ghidra-ctl's background start
        if (-not (Test-Path $settingsDir)) {
            if (-not $interactive) { throw "Ghidra $Ghidra has never been started; start $ghidraDir\ghidraRun.bat once, accept the user agreement, exit it, then rerun" }
            Write-Host ""
            Write-Host "  Ghidra now starts once by itself. Accept the user agreement, close the tips dialog," -ForegroundColor Yellow
            Write-Host "  then exit Ghidra (File > Exit)." -ForegroundColor Yellow
            Start-Process -FilePath (Join-Path $ghidraDir 'ghidraRun.bat') -WorkingDirectory $ghidraDir
            Read-Host "  Press Enter here once Ghidra is closed" | Out-Null
        }
    }
}
if ($GhidraOnly) {
    if ($Check) { if ($todo.Count) { exit 3 }; Step "up to date"; exit 0 }
    Step "done"; Write-Host "  Ghidra ${Ghidra}: $ghidraDir"; Write-Host "  JDK: $jdk"; exit 0
}

# 4. MCP server (ghidra-mcp and ghidra-ctl) in <folder>\ghidra-mcp ---------------------------------
# An existing install stays where it is (updated in place); otherwise -McpDir, asked, or by default
# Ghidra's parent folder.
if ($routerVenv) {
    $routerTarget = $routerVenv
    if ($McpDir -and (Join-Path (Get-FullPath $McpDir) 'ghidra-mcp') -ne $routerVenv) { Write-Host "  note: the MCP server is installed in $routerVenv; -McpDir ignored (delete that folder to move it)" }
} else {
    $routerTarget = Join-Path (Get-FullPath $(if ($McpDir) { $McpDir } elseif ($tools) { $tools } else { $parent })) 'ghidra-mcp'
}
Step "MCP server (ghidra-mcp, ghidra-ctl)"
$launchersOk = $true
foreach ($c in 'ghidra-mcp.exe', 'ghidra-ctl.exe') {
    $a = Join-Path $binDir $c; $b = Join-Path $routerTarget "Scripts\$c"
    if (-not (Test-Path -LiteralPath $a) -or -not (Test-Path -LiteralPath $b) -or
        (Get-FileHash -LiteralPath $a).Hash -ne (Get-FileHash -LiteralPath $b).Hash) { $launchersOk = $false }
}
$routerCurrent = $routerVer -and ([version]$routerVer -ge [version]$wheelVer) -and $launchersOk
if ($routerCurrent) {
    if ($routerVer -eq $wheelVer) { Write-Host "  up to date: $routerVer in $routerTarget" }
    else { Write-Host "  $routerVer in $routerTarget is newer than the release's ${wheelVer}: kept" }
} elseif ($Check) {
    Need "MCP server $wheelVer in $routerTarget (installed: $(if ($routerVer) { $routerVer } else { 'none' }))"
} else {
    if (-not $routerVenv -and -not $McpDir -and -not $Yes -and $interactive) {
        $routerTarget = Join-Path (Get-FullPath (Read-Folder "MCP server folder: it goes into <folder>\ghidra-mcp." (Split-Path $routerTarget -Parent))) 'ghidra-mcp'
    }
    $routerDirs += $routerTarget
    $py = Get-Python
    Write-Host "  $((Invoke-Native $py '-3', '--version') -join '')"
    Wait-RouterIdle
    if (-not (Test-Path -LiteralPath (Join-Path $routerTarget 'Scripts\python.exe'))) {
        if ((Test-Path -LiteralPath $routerTarget) -and (Get-ChildItem -LiteralPath $routerTarget -Force | Select-Object -First 1)) {
            throw "$routerTarget exists and is not a Python environment; move it away or pick another folder"
        }
        New-Item -ItemType Directory -Force -Path (Split-Path $routerTarget -Parent) | Out-Null
        Invoke-Native $py '-3', '-m', 'venv', $routerTarget | ForEach-Object { "  $_" }
        if ($LASTEXITCODE -ne 0) { throw "can't create the Python environment $routerTarget" }
    }
    Invoke-Native (Join-Path $routerTarget 'Scripts\python.exe') '-m', 'pip', 'install', '--disable-pip-version-check', '-q', '--upgrade', $wheel.FullName | ForEach-Object { "  $_" }
    if ($LASTEXITCODE -ne 0) { throw "pip install of $($wheel.Name) into $routerTarget failed (a file in use? close every Claude Code session, then rerun)" }
    $newVer = Get-VenvVersion $routerTarget
    if (-not $newVer) { throw "pip install of $($wheel.Name) into $routerTarget failed" }
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    foreach ($c in 'ghidra-mcp.exe', 'ghidra-ctl.exe') { Copy-Launcher $c }
    Add-UserPath $binDir
    Write-Host "  $(if ($routerVer) { "$routerVer -> " })$newVer in $routerTarget (launchers in $binDir)"
}
if ($ghidraDir -and (Test-Path $ctl)) {
    $gstatus = (Invoke-Native $ctl 'status') -join "`n"
    $seen = $false
    try { $seen = [bool](($gstatus | ConvertFrom-Json).installed_versions.PSObject.Properties[$Ghidra]) } catch { }
    if ($seen) { Write-Host "  ghidra-ctl sees Ghidra $Ghidra" }
    elseif ($Check) { Need "ghidra-ctl to see Ghidra $Ghidra" }
    else { Write-Host $gstatus; throw "ghidra-ctl status doesn't list Ghidra $Ghidra (check GHIDRA_TOOLS_DIR and the folder name $ghName)" }
}

# 5. GhidraMCP-Pro extension ----------------------------------------------------------------------
Step "GhidraMCP-Pro extension"
$pluginInstalled = $false
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [IO.Compression.ZipFile]::OpenRead($plugin.FullName)
try {
    $entry = $z.GetEntry('GhidraMCP-Pro/lib/GhidraMCP-Pro.jar')
    if (-not $entry) { throw "$($plugin.Name) has no GhidraMCP-Pro/lib/GhidraMCP-Pro.jar" }
    $s = $entry.Open(); try { $newSum = Get-Sha256 $s } finally { $s.Close() }
} finally { $z.Dispose() }
$extDir = Join-Path $settingsDir 'Extensions\GhidraMCP-Pro'
if (Test-ExtensionLocked $extDir) {
    if ($Check) { Need "permissions of $extDir (only administrators can read it)" }
    else { Repair-ExtensionAccess $extDir }
}
$jar = Join-Path $settingsDir 'Extensions\GhidraMCP-Pro\lib\GhidraMCP-Pro.jar'
$haveJar = [IO.File]::Exists($jar)
if ($haveJar -and (Get-FileHash -LiteralPath $jar -Algorithm SHA256).Hash -eq $newSum) {
    Write-Host "  up to date: $($plugin.Name)"
} elseif ($Check) {
    Need "extension $($plugin.Name) (installed: $(if ($haveJar) { 'another build' } else { 'none' }))"
} else {
    # Windows keeps the extension jar of a running Ghidra locked, so its folder can't be moved aside
    $skipPlugin = $false
    while ($true) {
        $running = @()
        try { $running = @((((Invoke-Native $ctl 'status') -join "`n") | ConvertFrom-Json).instances | Where-Object { $_.ghidra_version -eq $Ghidra }) } catch { }
        if (-not $running.Count) { break }
        Write-Host ""
        Write-Host "  Ghidra $Ghidra is running for: $(($running | ForEach-Object { $_.project }) -join ', ')" -ForegroundColor Yellow
        Write-Host "  Windows keeps its extension locked, so the new one can't be installed while it runs."
        if (-not $interactive) { throw "Ghidra $Ghidra is running; close it (ghidra-ctl close <project.gpr>), then rerun" }
        $c = [System.Management.Automation.Host.ChoiceDescription[]]@(
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Close them', 'ghidra-ctl close: save everything, then exit that Ghidra (not forced)'),
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Retry', 'Check again (after closing Ghidra yourself)'),
            (New-Object System.Management.Automation.Host.ChoiceDescription '&Skip', 'Keep the old extension for now'))
        $pick = $Host.UI.PromptForChoice('', '  Install the new extension:', $c, 0)
        if ($pick -eq 2) { $skipPlugin = $true; break }
        if ($pick -eq 0) {
            foreach ($i in $running) {
                Invoke-Native $ctl 'close', $i.gpr | ForEach-Object { "  $_" }
                if ($LASTEXITCODE -ne 0) { Write-Warning "$($i.project) was not closed (see above): save or close it in Ghidra, then Retry" }
            }
        }
    }
    if ($skipPlugin) {
        Write-Host "  extension not updated (Ghidra $Ghidra was running); rerun this script later"
    } else {
        $out = Invoke-Native $ctl 'install-extension', $Ghidra, $plugin.FullName
        $out | ForEach-Object { "  $_" }
        if ($LASTEXITCODE -ne 0) {
            if (-not (($out -join ' ') -match 'replace-other')) { throw "ghidra-ctl install-extension failed" }
            if (-not (Ask-YesNo "  Another Ghidra MCP plugin is installed for Ghidra $Ghidra. Move it aside (kept in ~\.local\state\ghidra-mcp\old-extensions) and install GhidraMCP-Pro?" 1)) { throw "extension not installed" }
            Invoke-Native $ctl 'install-extension', $Ghidra, $plugin.FullName, '--replace-other' | ForEach-Object { "  $_" }
            if ($LASTEXITCODE -ne 0) { throw "ghidra-ctl install-extension failed" }
        }
        $pluginInstalled = $true
    }
}

# 6. Claude Code ----------------------------------------------------------------------------------
if (-not $NoClaude) {
    Step "Claude Code"
    $mcpExe = Join-Path $binDir 'ghidra-mcp.exe'
    $claude = (Get-Command claude -ErrorAction SilentlyContinue).Source
    if (-not $claude) {
        Write-Host "  claude not found: add the MCP server later with"
        Write-Host "    claude mcp add --scope user $Name$(if ($wantTools) { " -e GHIDRA_TOOLS_DIR=$wantTools" }) -- `"$mcpExe`""
    } else {
        $curCmd = $null; $curTools = $null
        $cj = Join-Path $env:USERPROFILE '.claude.json'
        if (Test-Path -LiteralPath $cj) {
            try {
                $e = (Get-Content -LiteralPath $cj -Raw | ConvertFrom-Json).mcpServers.$Name
                if ($e) { $curCmd = [string]$e.command; $curTools = [string]$e.env.GHIDRA_TOOLS_DIR }
            } catch { }
        }
        if ($curCmd -eq $mcpExe -and "$curTools" -eq "$wantTools") {
            Write-Host "  MCP server '$Name': registered"
        } elseif ($Check) {
            Need "MCP server '$Name' -> $mcpExe"
        } else {
            if ($curCmd) { Invoke-Native $claude 'mcp', 'remove', $Name, '--scope', 'user' | Out-Null }
            $a = @('mcp', 'add', '--scope', 'user', $Name)        # the name goes before -e, which takes several values
            if ($wantTools) { $a += @('-e', "GHIDRA_TOOLS_DIR=$wantTools") }
            Invoke-Native $claude ($a + @('--', $mcpExe)) | ForEach-Object { "  $_" }
        }
    }

    # Hooks: entries that run ghidra-ctl hooks are replaced by the current ones
    if (-not $NoHooks) {
        $sj = Join-Path $claudeDir 'settings.json'
        $raw = if (Test-Path -LiteralPath $sj) { [IO.File]::ReadAllText($sj) } else { '{}' }
        try { $cfg = $raw | ConvertFrom-Json } catch { throw "$sj is not valid JSON; fix it, or rerun with -NoHooks" }
        if (-not $cfg) { $cfg = New-Object PSObject }
        $before = $cfg | ConvertTo-Json -Depth 50 -Compress
        $ctlFwd = $ctl -replace '\\', '/'
        $want = [ordered]@{
            SessionStart = @{ command = "`"$ctlFwd`" hook session-start"; timeout = 15 }
            Stop         = @{ command = "`"$ctlFwd`" hook stop"; timeout = 130 }
            SessionEnd   = @{ command = "`"$ctlFwd`" hook session-end"; timeout = 15 }
        }
        if (-not $cfg.PSObject.Properties['hooks']) { $cfg | Add-Member -NotePropertyName hooks -NotePropertyValue (New-Object PSObject) }
        foreach ($ev in $want.Keys) {
            $groups = @()
            if ($cfg.hooks.PSObject.Properties[$ev]) {
                foreach ($g in @($cfg.hooks.$ev)) {
                    $keep = @($g.hooks | Where-Object { [string]$_.command -notmatch 'ghidra-ctl(\.exe)?"? hook ' })
                    if ($keep.Count) { $g.hooks = $keep; $groups += $g }
                }
            }
            $groups += [PSCustomObject]@{ hooks = @([PSCustomObject]@{ type = 'command'; command = $want[$ev].command; timeout = $want[$ev].timeout }) }
            if ($cfg.hooks.PSObject.Properties[$ev]) { $cfg.hooks.$ev = $groups }
            else { $cfg.hooks | Add-Member -NotePropertyName $ev -NotePropertyValue $groups }
        }
        $after = $cfg | ConvertTo-Json -Depth 50 -Compress
        if ($after -eq $before) {
            Write-Host "  hooks: up to date"
        } elseif ($Check) {
            Need "hooks (SessionStart, Stop, SessionEnd) in $sj"
        } else {
            New-Item -ItemType Directory -Force -Path $claudeDir | Out-Null
            $note = ''
            if (Test-Path -LiteralPath $sj) { Copy-Item -LiteralPath $sj -Destination "$sj.bak-ghidramcp-pro" -Force; $note = ' (backup: settings.json.bak-ghidramcp-pro)' }
            Write-Utf8 $sj ($cfg | ConvertTo-Json -Depth 50)
            Write-Host "  hooks: SessionStart, Stop, SessionEnd in $sj$note"
        }
    }

    # CLAUDE.md: a marked section, replaced on update
    $section = Join-Path $Bundle 'claude-md-section.md'
    if (-not $NoClaudeMd -and (Test-Path -LiteralPath $section)) {
        $md = Join-Path $claudeDir 'CLAUDE.md'
        $begin = '<!-- GhidraMCP-Pro:begin -->'; $end = '<!-- GhidraMCP-Pro:end -->'
        $body = ([IO.File]::ReadAllText($section) -replace '\{\{MCP_NAME\}\}', $Name).TrimEnd() -replace "`r?`n", "`n"
        $block = "$begin`n$body`n$end"
        $text = if (Test-Path -LiteralPath $md) { [IO.File]::ReadAllText($md) -replace "`r`n", "`n" } else { '' }
        $pattern = '(?s)' + [regex]::Escape($begin) + '.*?' + [regex]::Escape($end)
        $m = [regex]::Match($text, $pattern)
        if ($m.Success -and $m.Value -eq $block) {
            Write-Host "  CLAUDE.md: up to date"
        } elseif (-not $m.Success -and $text.Contains("mcp__${Name}__")) {
            Write-Host "  CLAUDE.md already has its own section for mcp__${Name}__: left alone"
        } elseif ($Check) {
            Need "GhidraMCP-Pro section in $md"
        } elseif ($m.Success -or (Ask-YesNo "  Add a GhidraMCP-Pro section to $md (how Claude should use the tools)?" 0)) {
            New-Item -ItemType Directory -Force -Path $claudeDir | Out-Null
            if ($m.Success) { $text = $text.Substring(0, $m.Index) + $block + $text.Substring($m.Index + $m.Length) }
            else { $text = $(if ($text.Trim()) { $text.TrimEnd() + "`n`n" } else { '' }) + $block + "`n" }
            Write-Utf8 $md $text
            Write-Host "  CLAUDE.md: section $(if ($m.Success) { 'updated' } else { 'added' }) in $md"
        }
    }
}

# Done ---------------------------------------------------------------------------------------------
if ($Check) {
    if ($todo.Count) { exit 3 }
    Step "up to date"; exit 0
}
Step "done"
Write-Host "  Ghidra ${Ghidra}: $ghidraDir"
Write-Host "  JDK: $jdk"
Write-Host "  MCP server: $(Get-VenvVersion $routerTarget) in $routerTarget; extension $($plugin.Name)"
if ($pluginInstalled) { try {
    $running = @((((Invoke-Native $ctl 'status') -join "`n") | ConvertFrom-Json).instances | Where-Object { $_.ghidra_version -eq $Ghidra } | ForEach-Object { $_.project })
    if ($running.Count) { Write-Host "  note: running Ghidra $Ghidra instances keep the old extension until they restart: $($running -join ', ')" }
} catch { } }
if (-not $NoClaude) { Write-Host "  Restart Claude Code (or run /mcp) to load the MCP server and hooks." }
exit 0
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
