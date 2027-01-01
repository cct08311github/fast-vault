# Windows PowerShell 5.1. Only gui.rs supplies the synthetic file and stdin.
param([Parameter(Mandatory = $true)][ValidateRange(1, 20)][int] $Round)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-VerifiedGui {
    # check.yml has authenticated the CLI. Check the GUI in the same pinned
    # 2.8.0 x64 archive independently, before starting it or forwarding stdin.
    $zip = Join-Path $interop 'KeePassXC.zip'
    $pin = '48ff4f088e9ce70e241da1270e5081528dba77c38b17dae4aa6690ffc50fc828'
    if ($env:KEEPASSXC_SHA256 -ne $pin -or (Get-FileHash -LiteralPath $zip).Hash -ne $pin) {
        throw 'Unexpected portable archive'
    }
    $cli = (Get-Command keepassxc-cli.exe -CommandType Application).Source
    $exe = Join-Path (Split-Path -Parent $cli) 'KeePassXC.exe'
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entry = @($archive.Entries | Where-Object { $_.Name -ieq 'KeePassXC.exe' })
        if ($entry.Count -ne 1) { throw 'Missing or ambiguous GUI member' }
        $member = Join-Path "$interop\keepassxc" $entry[0].FullName
        if ([IO.Path]::GetFullPath($member) -ine $exe) { throw 'Unexpected GUI location' }
        $stream = $entry[0].Open()
        try {
            $hash = (Get-FileHash -InputStream $stream).Hash
        } finally {
            $stream.Dispose()
        }
        if ((Get-FileHash -LiteralPath $exe).Hash -ne $hash) { throw 'GUI differs from archive' }
    } finally {
        $archive.Dispose()
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $exe
    if ($sig.Status -ne 'Valid' -or
        $sig.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'DroidMonkey Apps, LLC') {
        throw 'Untrusted GUI'
    }
    return $exe
}

function Wait-Control($type, $namePattern) {
    $condition = [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::ControlTypeProperty, $type)
    do {
        Start-Sleep -Milliseconds 100
        $app.Refresh()
        if ($app.HasExited) { throw 'Unexpected exit' }
        $handle = $app.MainWindowHandle
        if ($handle -eq [IntPtr]::Zero -or $app.MainWindowTitle -cne 'FastVault - KeePassXC') {
            continue
        }
        # Never search the desktop or send keystrokes to a foreground window.
        $window = [Windows.Automation.AutomationElement]::FromHandle($handle)
        if ($window.Current.ProcessId -ne $app.Id) { throw 'Unexpected window owner' }
        $items = $window.FindAll([Windows.Automation.TreeScope]::Descendants, $condition)
        $found = $null
        foreach ($item in $items) {
            $info = $item.Current
            if ($info.ProcessId -ne $app.Id) { throw 'Unexpected control owner' }
            if ($info.IsEnabled -and !$info.IsOffscreen -and !$info.IsPassword -and
                $info.Name -cmatch $namePattern) {
                if ($null -ne $found) { throw 'Ambiguous control' }
                $found = $item
            }
        }
        if ($null -ne $found) { return $found }
    } while ($timer.Elapsed.TotalSeconds -lt 30)
    throw 'Control timeout'
}

$app = $null
$stage = 'isolated job'
try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
        $env:GITHUB_REPOSITORY -cne 'cct08311github/fast-vault' -or $env:GITHUB_JOB -cne 'interop' -or
        $env:GITHUB_WORKFLOW -cne 'Check' -or $env:RUNNER_OS -cne 'Windows' -or
        ![Console]::IsInputRedirected) {
        throw 'Requires the Windows interop job'
    }
    $interop = Join-Path $env:GITHUB_WORKSPACE 'target\interop'
    $dir = (Get-Location).ProviderPath
    if ((Split-Path -Parent $dir) -ine $interop -or
        (Split-Path -Leaf $dir) -cnotmatch "^gui-[0-9]+-$Round$" -or
        $PSScriptRoot -ine (Join-Path $env:GITHUB_WORKSPACE 'crates\vault-core\tests\programs')) {
        throw 'Unexpected test location'
    }
    $links = [IO.FileAttributes]::ReparsePoint
    if ((Get-Item -LiteralPath $dir).Attributes -band $links) { throw 'Linked test folder' }
    $files = @(Get-ChildItem -LiteralPath $dir -Force)
    if ($files.Count -ne 1 -or $files[0].Name -cne 'sample.kdbx' -or $files[0].PSIsContainer -or
        ($files[0].Attributes -band $links)) {
        throw 'Expected a fresh fixture'
    }
    $stage = 'portable GUI identity'
    Add-Type -AssemblyName System.IO.Compression.FileSystem, UIAutomationClient, UIAutomationTypes
    $gui = Get-VerifiedGui
    if ([Diagnostics.Process]::GetProcessesByName('KeePassXC').Length -ne 0) {
        throw 'Another instance exists'
    }

    $stage = 'start'
    $ini = @'
[General]
OpenPreviousDatabasesOnStartup=false
UpdateCheckMessageShown=true
AutoSaveAfterEveryChange=true
[GUI]
Language=en_US
CheckForUpdates=false
'@
    [IO.File]::WriteAllText("$dir\test.ini", $ini, [Text.Encoding]::ASCII)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $gui
    $start.WorkingDirectory = $dir
    $start.Arguments = '--config "{0}\test.ini" --localconfig "{0}\local.ini" --pw-stdin "{0}\sample.kdbx"' -f $dir
    $start.UseShellExecute = $false
    $start.EnvironmentVariables['TEMP'] = $dir
    $start.EnvironmentVariables['TMP'] = $dir
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $app = [Diagnostics.Process]::Start($start)
    $app.BeginOutputReadLine()
    $app.BeginErrorReadLine()
    # Preserve the UTF-8 bytes from sample() without using the command line,
    # the clipboard, a text file or the shell's default code page.
    [Console]::OpenStandardInput().CopyTo($app.StandardInput.BaseStream)
    $app.StandardInput.Close()

    $timer = [Diagnostics.Stopwatch]::StartNew()
    $button = [Windows.Automation.ControlType]::Button
    $invoke = [Windows.Automation.InvokePattern]::Pattern
    $newEntry = '^New Entry(?:\.\.\.|\u2026)?$'
    $stage = 'unlocked New Entry'
    (Wait-Control $button $newEntry).GetCurrentPattern($invoke).Invoke()
    $stage = 'title'
    $edit = Wait-Control ([Windows.Automation.ControlType]::Edit) '^Title field$'
    $value = $edit.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
    $value.SetValue("KeePassXC $Round")
    if ($value.Current.Value -cne "KeePassXC $Round") { throw 'Title not accepted' }
    $stage = 'confirm'
    (Wait-Control $button '^OK$').GetCurrentPattern($invoke).Invoke()
    $stage = 'return from editor and save'
    $null = Wait-Control $button $newEntry
    $stage = 'close'
    if (!$app.CloseMainWindow() -or !$app.WaitForExit(15000) -or $app.ExitCode -ne 0) {
        throw 'GUI did not exit cleanly'
    }
} catch {
    # No window text, data values, paths or process output in public logs.
    $line = $_.InvocationInfo.ScriptLineNumber
    [Console]::Error.WriteLine("GUI round $Round failed during $stage at line $line ($($_.Exception.GetType().Name))")
    exit 1
} finally {
    if ($null -ne $app) {
        if (!$app.HasExited) {
            $app.Kill()
            $null = $app.WaitForExit(5000)
        }
        $app.Dispose()
    }
}
