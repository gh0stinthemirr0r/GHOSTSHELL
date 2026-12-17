# Runs GhostShell's PowerShell integration outside a terminal and reports what it does, as JSON
# after a @@JSON@@ line (the prompt marks it writes to the console come before). Used by
# powershell.test.ts with -NoProfile, in a throwaway folder with a made-up git repository.
param([string]$Integration, [string]$Repo, [switch]$Custom)

[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location -LiteralPath $Repo

# a completer from "your profile", which the integration must leave alone
Register-ArgumentCompleter -Native -CommandName cargo -ScriptBlock {
    [System.Management.Automation.CompletionResult]::new('from-your-profile', 'from-your-profile', 'ParameterValue', 'x')
}
if ($Custom) {
    function Global:prompt { "custom:$? > " }
}
# commands typed at a prompt land in the history; here a stand-in reports one (Windows
# PowerShell 5.1's Add-History takes no made-up entries, and a function wins over the cmdlet)
$Global:FakeHistory = $null
function Global:Get-History([int]$Count) { $Global:FakeHistory }

if ($env:GHOSTLINE_TEST_KEYS -eq '1') {
    Import-Module PSReadLine -ErrorAction Stop
    Set-PSReadLineOption -EditMode Windows
    Set-PSReadLineKeyHandler -Chord UpArrow -Function PreviousHistory
    Set-PSReadLineKeyHandler -Chord DownArrow -Function EndOfLine
    Set-PSReadLineKeyHandler -Chord Ctrl+r -Function BeginningOfLine
}

. $Integration -Prompt -Completions -Git -SlowMs 2000

function Complete([string]$line) {
    (TabExpansion2 -inputScript $line -cursorColumn $line.Length).CompletionMatches | ForEach-Object { $_.CompletionText }
}

$first = prompt
$Global:FakeHistory = [pscustomobject]@{
    Id = 1
    CommandLine = 'exit 3'
    StartExecutionTime = (Get-Date).AddSeconds(-3)
    EndExecutionTime = Get-Date
}
if ($IsWindows -or $env:OS -eq 'Windows_NT') { cmd.exe /c exit 3 } else { sh -c 'exit 3' }
$failed = prompt

if ($env:GHOSTLINE_TEST_KEYS -eq '1') {
    $session = Get-GhostLineSession
    $active = @{}
    foreach ($binding in Get-PSReadLineKeyHandler -Bound) { $active[$binding.Key] = $binding.Function }
    Restore-GhostLineKeys
    $restored = @{}
    foreach ($binding in Get-PSReadLineKeyHandler -Bound) { $restored[$binding.Key] = $binding.Function }
    ''
    '@@JSON@@'
    [ordered]@{
        before = $active.UpArrow
        after = $restored.UpArrow
        custom = $active.DownArrow
        search = $active['Ctrl+r']
        session = $session
        changed = (Get-GhostLineSession).ChangedKeys.Count
    } | ConvertTo-Json -Compress -Depth 4
    return
}

$report = [ordered]@{
    version = "$($PSVersionTable.PSVersion)"
    themed = $Global:__GhostShell.ThemedPrompt
    registered = @($Global:__GhostShell.Registered)
    checkout = @(Complete 'git checkout ')
    switchSub = @(Complete 'git sw')
    amend = @(Complete 'git commit --am')
    upperB = @(Complete 'git checkout -B')
    remotes = @(Complete 'git push ')
    add = @(Complete 'git add ')
    scripts = @(Complete 'npm run ')
    docker = @(Complete 'docker comp')
    kube = @(Complete 'kubectl get po')
    cargo = @(Complete 'cargo ')
    first = $first
    failed = $failed
}
''
'@@JSON@@'
$report | ConvertTo-Json -Compress -Depth 4
