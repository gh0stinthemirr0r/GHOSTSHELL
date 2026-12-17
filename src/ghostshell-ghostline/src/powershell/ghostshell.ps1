# GhostShell integration for PowerShell (F-411)
#
# GhostShell writes this file and loads it into its own PowerShell tabs after your profile, with
#     pwsh -NoExit -Command "try { . '<this file>' } catch { }"
# It never changes your $PROFILE, and PowerShell windows started outside GhostShell never run it.
# Turn it off, or its parts, in Settings > GhostLine > PowerShell. PSReadLine stays in charge of
# editing; this only adds:
#
#  - Prompt marks (OSC 133 A/B/C/D with the exit code) and the current folder (OSC 9;9), so
#    GhostShell can mark each command, color it by its result, jump between commands, react to
#    failed and long-running commands and open new tabs in the same folder.
#  - -Prompt: the NEON GRID prompt in the terminal palette's colors, only when you have not set a
#    prompt of your own (oh-my-posh, Starship or any prompt function keep theirs). -Git adds the
#    branch, -SlowMs the time of commands that took at least that long.
#  - -Completions: Tab completion for git, npm, docker, kubectl and the other tools GhostLine
#    knows, from the same grammars. A command that already has a completer (posh-git, a tool's
#    own completion script) keeps it.
#
# Written for Windows PowerShell 5.1 and PowerShell 7 alike, ASCII only.

param([switch]$Prompt, [switch]$Completions, [switch]$Git, [int]$SlowMs = 0)

if ($Global:__GhostShell) {
    return
}

$Global:__GhostShell = @{
    LastHistoryId = -1
    LastExitCode = $Global:LASTEXITCODE
    LastDuration = 0
    Esc = [string][char]27
    Bel = [string][char]7
    Git = [bool]$Git
    SlowMs = $SlowMs
    UserPrompt = $function:prompt
    ThemedPrompt = $false
    ReadLineStatus = $false
    Grammars = $null
    CompletionData = $null
    Registered = @()
    ReportDirectory = $env:GHOSTLINE_REPORT_CWD -ne '0'
    OriginalKeys = @{}
    AppliedKeys = @{}
    EditMode = $null
    SaveHistory = 'Shell default'
}

& {
    # a child scope, so turning strict mode off here leaves yours alone
    Set-StrictMode -Off
    $gs = $Global:__GhostShell

    # ---------------------------------------------------------------- git
    # read from the repository files, without starting git

    function Global:__GhostShell_GitDir {
        Set-StrictMode -Off
        $location = $executionContext.SessionState.Path.CurrentLocation
        if ($location.Provider.Name -ne 'FileSystem') {
            return $null
        }
        $dir = $location.ProviderPath
        while ($dir) {
            $dotGit = Join-Path $dir '.git'
            if (Test-Path -LiteralPath $dotGit -PathType Container) {
                return $dotGit
            }
            if (Test-Path -LiteralPath $dotGit -PathType Leaf) {
                # a worktree or submodule: .git names the real git directory
                $line = Get-Content -LiteralPath $dotGit -TotalCount 1 -ErrorAction SilentlyContinue
                if ($line -match '^gitdir:\s*(.+)$') {
                    $target = $Matches[1].Trim()
                    if (-not [IO.Path]::IsPathRooted($target)) {
                        $target = Join-Path $dir $target
                    }
                    return [IO.Path]::GetFullPath($target)
                }
            }
            $parent = Split-Path -Path $dir -Parent
            if (-not $parent -or $parent -eq $dir) {
                break
            }
            $dir = $parent
        }
        $null
    }

    function Global:__GhostShell_GitCommonDir([string]$gitDir) {
        $file = Join-Path $gitDir 'commondir'
        if (Test-Path -LiteralPath $file) {
            $target = (Get-Content -LiteralPath $file -TotalCount 1).Trim()
            if (-not [IO.Path]::IsPathRooted($target)) {
                $target = Join-Path $gitDir $target
            }
            return [IO.Path]::GetFullPath($target)
        }
        $gitDir
    }

    function Global:__GhostShell_GitHead {
        Set-StrictMode -Off
        $gitDir = __GhostShell_GitDir
        if (-not $gitDir) {
            return $null
        }
        $line = Get-Content -LiteralPath (Join-Path $gitDir 'HEAD') -TotalCount 1 -ErrorAction SilentlyContinue
        if ($line -match '^ref:\s*refs/heads/(.+)$') {
            return $Matches[1].Trim()
        }
        if ($line -match '^[0-9a-f]{7}') {
            # detached HEAD
            return $line.Substring(0, 7)
        }
        $null
    }

    # ------------------------------------------------------------- prompt
    $isDefaultPrompt = $gs.UserPrompt -and ($gs.UserPrompt.ToString() -match '^\s*"PS \$\(\$executionContext\.SessionState\.Path\.CurrentLocation\)')
    $gs.ThemedPrompt = [bool]$Prompt -and $isDefaultPrompt
    # Only remap known built-in handlers. Preserve Vi, custom script blocks,
    # user-defined readers, predictions and the user's AddToHistoryHandler.
    function Global:Get-GhostLineSession {
        $state = $Global:__GhostShell
        [pscustomobject]@{
            EditMode = $state.EditMode
            ChangedKeys = @($state.AppliedKeys.Keys)
            History = $state.SaveHistory
            ReportsDirectory = $state.ReportDirectory
            BuiltInPrompt = $state.ThemedPrompt
        }
    }
    function Global:Restore-GhostLineKeys {
        $state = $Global:__GhostShell
        if (-not $state.AppliedKeys.Count) { return }
        if ($state.EditMode -ne (Get-PSReadLineOption).EditMode) { return }
        foreach ($key in @($state.AppliedKeys.Keys)) {
            $binding = Get-PSReadLineKeyHandler -Bound | Where-Object { $_.Key -eq $key }
            if ($binding -and $binding.Function -eq $state.AppliedKeys[$key]) {
                Set-PSReadLineKeyHandler -Chord $key -Function $state.OriginalKeys[$key] -ErrorAction Stop
            }
            $state.AppliedKeys.Remove($key)
        }
    }
    $readLine = Get-Item Function:\PSConsoleHostReadLine -ErrorAction SilentlyContinue
    if (Get-Module PSReadLine) {
        try {
            $options = Get-PSReadLineOption -ErrorAction Stop
            $gs.EditMode = $options.EditMode
            if ($env:GHOSTLINE_SESSION_ONLY -eq '1') {
                Set-PSReadLineOption -HistorySaveStyle SaveNothing -ErrorAction Stop
            }
            $gs.SaveHistory = [string](Get-PSReadLineOption).HistorySaveStyle
            if ($env:GHOSTLINE_KEYS -eq '1' -and $readLine.ModuleName -eq 'PSReadLine' -and $options.EditMode -in 'Windows','Emacs') {
                $rules = @{
                    UpArrow = @('PreviousHistory', 'HistorySearchBackward')
                    DownArrow = @('NextHistory', 'HistorySearchForward')
                }
                if ($env:GHOSTLINE_KEEP_SEARCH -ne '1') { $rules['Ctrl+r'] = @('RedrawLine', 'ReverseSearchHistory') }
                foreach ($binding in Get-PSReadLineKeyHandler -Bound) {
                    $key = $binding.Key
                    if ($rules.ContainsKey($key) -and $binding.Function -eq $rules[$key][0]) {
                        $gs.OriginalKeys[$key] = $binding.Function
                        Set-PSReadLineKeyHandler -Chord $key -Function $rules[$key][1] -ErrorAction Stop
                        $gs.AppliedKeys[$key] = $rules[$key][1]
                    }
                }
            }
        } catch { }
    }
    if ($env:GHOSTLINE_SESSION_ONLY -eq '1' -and $gs.SaveHistory -ne 'SaveNothing') {
        Write-Warning 'GhostLine could not disable PSReadLine history saving. Check your shell before entering sensitive text.'
    }
    if ($gs.ThemedPrompt -and $env:GHOSTLINE_LAYOUT -ne 'one' -and (Get-Module PSReadLine)) {
        # a two-line prompt: PSReadLine redraws from the line above the input
        try { Set-PSReadLineOption -ExtraPromptLineCount 1 } catch { }
    }

    function Global:__GhostShell_Prompt([bool]$failed) {
        Set-StrictMode -Off
        $gs = $Global:__GhostShell
        $e = $gs.Esc
        # palette slots rather than fixed colors, so the prompt re-themes with the pack
        $frame = "$e[35m"
        $dim = "$e[90m"
        $path = "$e[1;36m"
        $branch = "$e[33m"
        $caret = if ($failed) { "$e[1;91m" } else { "$e[1;95m" }
        $reset = "$e[0m"
        $location = $executionContext.SessionState.Path.CurrentLocation
        $where = if ($location.Provider.Name -eq 'FileSystem') { $location.ProviderPath } else { $location.Path }
        $where = $where -replace '[\p{Cc}\p{Cf}]','?'
        $text = [System.Text.StringBuilder]::new()
        $palette = $env:GHOSTLINE_PALETTE
        if ($palette) {
            $cols = [Math]::Max(12, [Console]::WindowWidth - 18)
            if ($where.Length -gt $cols) { $where = '...' + $where.Substring($where.Length - $cols + 3) }
            $prefix = switch ($palette) {
                'ronin' { "$e[30;103m PS $reset$e[1;96m" }
                'palm'  { "$e[30;105m PS $reset$e[38;2;177;255;222m" }
                'mono'  { "$e[30;107m PS $reset$e[97m" }
                'ascii' { 'PS' }
                default { "$e[30;106m PS $reset$e[1;96m" }
            }
            $edge = if ($env:GHOSTLINE_SEPARATOR -eq 'minimal') { ' ' } elseif ($env:GHOSTLINE_SEPARATOR -eq 'flat' -or $palette -eq 'ascii') { ' | ' } else { " $([char]0x25B6) " }
            $order = if ($env:GHOSTLINE_SEGMENTS) { @($env:GHOSTLINE_SEGMENTS.Split(',') | Select-Object -Unique) } else { @('shell','path','git','duration','failure') }
            $parts = @{ shell = $prefix; path = $where -replace '[\p{Cc}\p{Cf}]','?' }
            $width = [Console]::WindowWidth
            if ($width -lt 1) { $width = 80 }
            if ($parts.path.Length -gt [math]::Max(12, [int]($width * 0.4))) {
                $keep = [math]::Max(9, [int]($width * 0.4) - 3)
                $parts.path = '...' + $parts.path.Substring($parts.path.Length - $keep)
            }
            if ($failed) { $parts.failure = 'FAIL' }
            if ($width -gt 40) {
                if ($gs.Git -and 'git' -in $order -and $where -notlike '\\*') {
                    $head = __GhostShell_GitHead
                    if ($head) { $parts.git = ($head -replace '[\p{Cc}\p{Cf}]','?') -replace '^(.{28}).{2,}$','$1...' }
                }
                if ('kube' -in $order -and $env:KUBE_CONTEXT -match '^[A-Za-z0-9_.:@/-]{1,42}$') {
                    $parts.kube = 'k8s ' + $env:KUBE_CONTEXT
                    if ($env:KUBE_NAMESPACE -match '^[A-Za-z0-9_.-]{1,30}$') { $parts.kube += '/' + $env:KUBE_NAMESPACE }
                }
                if ('venv' -in $order -and $env:VIRTUAL_ENV) {
                    $name = ($env:VIRTUAL_ENV.TrimEnd('/','\') -split '[\\/]')[-1]
                    if ($name -match '^[A-Za-z0-9_.-]{1,32}$') { $parts.venv = 'venv ' + $name }
                }
                if ($gs.SlowMs -gt 0 -and $gs.LastDuration -ge $gs.SlowMs) {
                    $parts.duration = '{0:0.0}s' -f ($gs.LastDuration / 1000)
                }
            }
            foreach ($optional in @('duration','venv','kube','git','')) {
                $rendered = (@(foreach ($key in $order) { if ($parts.ContainsKey($key)) { $parts[$key] } }) -join $edge)
                if (($rendered -replace '\x1b\[[0-9;]*m','').Length -lt ($width - 5)) { break }
                if ($optional) { $parts.Remove($optional) }
            }
            [void]$text.Append($rendered)
            if ($palette -ne 'ascii') { [void]$text.Append($reset) }
        } else {
            [void]$text.Append("$frame$([char]0x256D)$([char]0x2500) $dim" + 'PS ' + "$path$where$reset")
        }
        if (-not $palette -and $gs.Git) {
            $name = (__GhostShell_GitHead) -replace '[\p{Cc}\p{Cf}]','?'
            if ($name) {
                [void]$text.Append(" $dim$([char]0x00B7)$reset $branch$name$reset")
            }
        }
        if (-not $palette -and $gs.SlowMs -gt 0 -and $gs.LastDuration -ge $gs.SlowMs) {
            $seconds = $gs.LastDuration / 1000
            $took = if ($seconds -ge 60) { '{0}m {1}s' -f [math]::Floor($seconds / 60), [math]::Floor($seconds % 60) } else { '{0:0.0}s' -f $seconds }
            [void]$text.Append(" $dim$([char]0x00B7) $took$reset")
        }
        $lead = if ($env:GHOSTLINE_LAYOUT -eq 'one') { ' ' } else { "`n" }
        if ($palette -in 'ascii','mono') {
            $indicator = if ($failed) { '! > ' } else { '> ' }
            [void]$text.Append($lead + $indicator)
        } else {
            [void]$text.Append("$lead$frame$([char]0x2570)$([char]0x2500)$caret$([char]0x276F)$reset ")
        }
        if ($nestedPromptLevel -gt 0) {
            [void]$text.Append("$dim$('>' * $nestedPromptLevel)$reset ")
        }
        $text.ToString()
    }

    function Global:prompt {
        # first, before anything else resets it: did the last command succeed?
        $ok = $?
        $code = $Global:LASTEXITCODE
        Set-StrictMode -Off
        $gs = $Global:__GhostShell
        $e = $gs.Esc
        $b = $gs.Bel
        $marks = [System.Text.StringBuilder]::new()
        $last = Get-History -Count 1
        $ran = [bool]($last -and $last.Id -ne $gs.LastHistoryId)
        if ($gs.LastHistoryId -ne -1) {
            if ($ran) {
                # a native command's own exit code when it set one, otherwise 1 for a failure
                $exit = if ($ok) { 0 } elseif ($code -is [int] -and $code -ne 0 -and $code -ne $gs.LastExitCode) { $code } else { 1 }
                [void]$marks.Append("$e]133;D;$exit$b")
            } else {
                # Enter on an empty line, or Ctrl+C: the command ended without a result
                [void]$marks.Append("$e]133;D$b")
            }
        }
        $gs.LastDuration = if ($ran) { ($last.EndExecutionTime - $last.StartExecutionTime).TotalMilliseconds } else { 0 }
        $gs.LastHistoryId = if ($last) { $last.Id } else { 0 }
        $gs.LastExitCode = $code
        [void]$marks.Append("$e]133;A$b")
        $location = $executionContext.SessionState.Path.CurrentLocation
        if ($gs.ReportDirectory -and $location.Provider.Name -eq 'FileSystem' -and $location.ProviderPath -notmatch '[\p{Cc}\p{Cf}"]') {
            [void]$marks.Append("$e]9;9;`"$($location.ProviderPath)`"$b")
        }
        # written now, so a prompt that draws itself with Write-Host still comes after the marks
        [Console]::Write($marks.ToString())

        $Global:LASTEXITCODE = $code
        if ($gs.ThemedPrompt) {
            $text = __GhostShell_Prompt ($ran -and -not $ok)
        } else {
            # hand your prompt the same $? it would have seen without this wrapper
            if (-not $ok) {
                Write-Error 'GhostShell: the last command failed' -ErrorAction Ignore
            }
            $text = & $gs.UserPrompt
        }
        $Global:LASTEXITCODE = $code
        "$text$e]133;B$b"
    }

    # ---------------------------------------------- command started (C)
    # only around PSReadLine's own reader: a tool that replaced it keeps its version
    if ($readLine -and $readLine.ModuleName -eq 'PSReadLine') {
        # PSReadLine 2.1+ passes the last status on (for its error color), 2.0 does not
        $gs.ReadLineStatus = $readLine.ScriptBlock.ToString() -match 'lastRunStatus'
        function Global:PSConsoleHostReadLine {
            $lastRunStatus = $?
            Microsoft.PowerShell.Core\Set-StrictMode -Off
            $line = if ($Global:__GhostShell.ReadLineStatus) {
                [Microsoft.PowerShell.PSConsoleReadLine]::ReadLine($host.Runspace, $ExecutionContext, $lastRunStatus)
            } else {
                [Microsoft.PowerShell.PSConsoleReadLine]::ReadLine($host.Runspace, $ExecutionContext)
            }
            [Console]::Write("$([char]27)]133;C$([char]7)")
            $line
        }
    }

    # ---------------------------------------------------------- completion
    if (-not $Completions) {
        return
    }

    # the grammars, parsed on the first Tab: [name, node] and [flag, text] pairs, so names that
    # differ only in case (-b and -B) stay apart
    $gs.CompletionData = @'
__GHOSTSHELL_COMPLETION_DATA__
'@
    $commands = @(__GHOSTSHELL_COMMANDS__)

    function Global:__GhostShell_HasCompleter([string]$name) {
        # completers registered before this script ran: your profile, posh-git, a tool's own script
        try {
            $flags = [Reflection.BindingFlags]'NonPublic,Instance'
            $context = $ExecutionContext.GetType().GetField('_context', $flags).GetValue($ExecutionContext)
            $table = $context.GetType().GetProperty('NativeArgumentCompleters', $flags).GetValue($context)
            return [bool]($table -and ($table.ContainsKey($name) -or $table.ContainsKey("$name.exe")))
        } catch {
            return $false
        }
    }

    function Global:__GhostShell_GitRefs([string[]]$kinds) {
        Set-StrictMode -Off
        $gitDir = __GhostShell_GitDir
        if (-not $gitDir) {
            return @()
        }
        $common = __GhostShell_GitCommonDir $gitDir
        $names = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
        foreach ($kind in $kinds) {
            $root = [IO.Path]::Combine($common, 'refs', $kind)
            if (Test-Path -LiteralPath $root -PathType Container) {
                foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue) {
                    $name = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
                    if ($kind -eq 'remotes' -and $name.EndsWith('/HEAD')) {
                        continue
                    }
                    [void]$names.Add($name)
                }
            }
        }
        $packed = Join-Path $common 'packed-refs'
        if (Test-Path -LiteralPath $packed) {
            foreach ($line in Get-Content -LiteralPath $packed -ErrorAction SilentlyContinue) {
                if ($line -match '^[0-9a-f]{40,64} refs/(heads|remotes|tags)/(.+)$' -and $kinds -contains $Matches[1] -and -not $Matches[2].EndsWith('/HEAD')) {
                    [void]$names.Add($Matches[2])
                }
            }
        }
        @($names)
    }

    function Global:__GhostShell_GitRemotes {
        Set-StrictMode -Off
        $gitDir = __GhostShell_GitDir
        if (-not $gitDir) {
            return @()
        }
        $config = Join-Path (__GhostShell_GitCommonDir $gitDir) 'config'
        if (-not (Test-Path -LiteralPath $config)) {
            return @()
        }
        @(Get-Content -LiteralPath $config -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_ -match '^\s*\[remote\s+"([^"]+)"\]') { $Matches[1] }
        })
    }

    function Global:__GhostShell_NpmScripts {
        Set-StrictMode -Off
        $location = $executionContext.SessionState.Path.CurrentLocation
        if ($location.Provider.Name -ne 'FileSystem') {
            return @()
        }
        $dir = $location.ProviderPath
        while ($dir) {
            $manifest = Join-Path $dir 'package.json'
            if (Test-Path -LiteralPath $manifest -PathType Leaf) {
                try {
                    $scripts = (Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json).scripts
                    if ($scripts) {
                        return @($scripts.PSObject.Properties | ForEach-Object { $_.Name })
                    }
                } catch { }
                return @()
            }
            $parent = Split-Path -Path $dir -Parent
            if (-not $parent -or $parent -eq $dir) {
                break
            }
            $dir = $parent
        }
        @()
    }

    function Global:__GhostShell_SshHosts {
        Set-StrictMode -Off
        $config = [IO.Path]::Combine([Environment]::GetFolderPath('UserProfile'), '.ssh', 'config')
        if (-not (Test-Path -LiteralPath $config)) {
            return @()
        }
        @(Get-Content -LiteralPath $config -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_ -match '^\s*Host\s+(.+)$') {
                $Matches[1] -split '\s+' | Where-Object { $_ -and $_ -notmatch '[*?!]' }
            }
        })
    }

    function Global:__GhostShell_Values([string]$kind) {
        switch ($kind) {
            'git-branches' { return __GhostShell_GitRefs @('heads') }
            'git-refs' { return __GhostShell_GitRefs @('heads', 'remotes', 'tags') }
            'git-remotes' { return __GhostShell_GitRemotes }
            'npm-scripts' { return __GhostShell_NpmScripts }
            'ssh-hosts' { return __GhostShell_SshHosts }
            'kube-resources' { return $Global:__GhostShell.Grammars.k }
        }
        # files, folders and programs: PowerShell's own completion does those
        @()
    }

    function Global:__GhostShell_Result([string]$text, [string]$type, [string]$tip) {
        $insert = if ($text -match "[\s'`"`$``&(){};,|<>@#]") { "'" + $text.Replace("'", "''") + "'" } else { $text }
        if (-not $tip) {
            $tip = $text
        }
        [System.Management.Automation.CompletionResult]::new($insert, $text, $type, $tip)
    }

    function Global:__GhostShell_Child($node, [string]$word) {
        # subcommands by exact name, then by the lower-case name (as GhostLine does)
        if (-not $node.s) {
            return $null
        }
        foreach ($pair in $node.s) {
            if ($pair[0] -ceq $word) {
                return $pair[1]
            }
        }
        $lower = $word.ToLowerInvariant()
        foreach ($pair in $node.s) {
            if ($pair[0] -ceq $lower) {
                return $pair[1]
            }
        }
        $null
    }

    $gs.Completer = {
        param($wordToComplete, $commandAst, $cursorPosition)
        Set-StrictMode -Off
        $gs = $Global:__GhostShell
        if (-not $gs.Grammars) {
            $gs.Grammars = $gs.CompletionData | ConvertFrom-Json
        }
        $elements = $commandAst.CommandElements
        $name = [IO.Path]::GetFileNameWithoutExtension($elements[0].Extent.Text.Trim("'", '"')).ToLowerInvariant()
        $node = $null
        foreach ($pair in $gs.Grammars.c) {
            if ($pair[0] -ceq $name) {
                $node = $pair[1]
                break
            }
        }
        if (-not $node) {
            return
        }

        # walk the words before the cursor, like GhostLine: flags are skipped, and subcommands
        # count only until the first positional argument
        $positional = 0
        for ($i = 1; $i -lt $elements.Count; $i++) {
            $element = $elements[$i]
            if ($element.Extent.EndOffset -ge $cursorPosition) {
                break
            }
            $arg = $element.Extent.Text
            if ($arg.StartsWith('-') -or $arg.StartsWith('/')) {
                continue
            }
            $next = if ($positional -eq 0) { __GhostShell_Child $node $arg } else { $null }
            if ($null -eq $next) {
                $positional++
            } else {
                $node = $next
            }
        }

        $word = [string]$wordToComplete
        $results = [System.Collections.Generic.List[System.Management.Automation.CompletionResult]]::new()
        if ($positional -eq 0 -and $node.s) {
            foreach ($pair in $node.s) {
                if ($pair[0].StartsWith($word, [StringComparison]::OrdinalIgnoreCase)) {
                    $results.Add((__GhostShell_Result $pair[0] 'ParameterValue' $pair[1].d))
                }
            }
        }
        if ($word.StartsWith('-')) {
            foreach ($pair in @($node.f)) {
                if ($pair -and $pair[0].StartsWith($word, [StringComparison]::Ordinal)) {
                    $results.Add((__GhostShell_Result $pair[0] 'ParameterName' $pair[1]))
                }
            }
        } elseif ($node.a) {
            foreach ($value in @(__GhostShell_Values $node.a)) {
                if ($value -and $value.StartsWith($word, [StringComparison]::OrdinalIgnoreCase)) {
                    $results.Add((__GhostShell_Result $value 'ParameterValue' $value))
                }
            }
        }
        # nothing to offer: PowerShell falls back to file names
        $results
    }

    foreach ($name in $commands) {
        if ((__GhostShell_HasCompleter $name) -or ($name -eq 'git' -and (Get-Module posh-git))) {
            continue
        }
        Register-ArgumentCompleter -Native -CommandName $name -ScriptBlock $gs.Completer
        $gs.Registered += $name
    }
}
