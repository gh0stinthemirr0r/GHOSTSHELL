// From src: node scripts/driver/native-acceptance.mjs [path/to/GHOSTSHELL.exe]
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { launchPackaged } from './packaged-security.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const exe = process.argv[2]
const shells = [
    path.join(process.env.ProgramFiles, 'PowerShell', '7', 'pwsh.exe'),
    path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
].filter(shell => fs.existsSync(shell))
assert.ok(shells.length, 'Install PowerShell to exercise a real Windows terminal')
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-native-acceptance-'))
const config = path.join(work, 'config.yaml')
const controls = [
    ['Native shell history keys', 'nativeKeys', false],
    ['PowerShell history keys', 'historyKeys', false],
    ['Keep my Ctrl+R binding', 'preserveSearch', true],
    ['Native prompt marks', 'nativeMarks', false],
    ['Request session-only shell history', 'nativeSessionHistory', false],
]

async function until (check, label) {
    for (let i = 0; i < 200; i++) {
        if (check()) { return }
        await delay(100)
    }
    throw new Error('Timed out waiting for ' + label)
}

async function settings (page, first) {
    await page.waitForSelector('profile-tree .sm-row', { timeout: 45000 })
    await page.keyboard.press('Control+Comma')
    await page.locator('settings-tab a').filter({ hasText: 'GhostLine' }).first().click()
    const body = page.locator('settings-tab-body').filter({ hasText: 'Prompt studio' }).first()
    await body.waitFor()
    for (const [label, , initial] of controls) {
        const row = body.locator('.form-line').filter({ has: page.getByText(label, { exact: true }) })
        const toggle = row.locator('toggle')
        assert.equal(await toggle.locator('input').isChecked(), first ? initial : !initial, label)
        if (first) {
            await toggle.click()
            assert.equal(await toggle.locator('input').isChecked(), !initial, label)
        }
    }
}

// Test only the fixture's PSReadLine bindings. No screen or clipboard reads.
// Startup skips all $PROFILE scripts and redirects history before the first prompt.
function localProfile (command, i) {
    const dir = path.join(work, 'shell-' + i)
    fs.mkdirSync(dir)
    fs.writeFileSync(path.join(dir, 'probe.ps1'), [
        "$ErrorActionPreference = 'Stop'",
        'function Snapshot {',
        '  $session = Get-GhostLineSession',
        '  $handlers = @{}',
        '  foreach ($entry in Get-PSReadLineKeyHandler -Bound) { $handlers[$entry.Key] = $entry.Function }',
        '  @{ history = $session.History; style = [string](Get-PSReadLineOption).HistorySaveStyle;',
        '     changed = @($session.ChangedKeys); up = $handlers.UpArrow; down = $handlers.DownArrow }',
        '}',
        '$before = Snapshot',
        'Restore-GhostLineKeys',
        '$after = Snapshot',
        '$data = @{ before = $before; after = $after; version = [string]$PSVersionTable.PSVersion }',
        "[IO.File]::WriteAllText((Join-Path $env:GS_FIXTURE 'result.json'), ($data | ConvertTo-Json -Depth 4))",
    ].join('\r\n'))
    return {
        id: 'local:acceptance-' + i, type: 'local', name: 'Native acceptance ' + i,
        options: {
            command, cwd: dir, shellType: 'powershell',
            args: ['-NoLogo', '-NoProfile', '-NoExit', '-Command', [
                "Set-PSReadLineOption -HistorySavePath (Join-Path $env:GS_FIXTURE 'history.txt')",
                'function Test-Helpers { Test-Path Function:\\Get-GhostLineSession,Function:\\Restore-GhostLineKeys | Set-Content -Encoding Ascii blocked.txt }',
                "[IO.File]::WriteAllText((Join-Path $env:GS_FIXTURE 'ready'), [string](Get-ExecutionPolicy))",
            ].join('; ')],
            env: { GS_FIXTURE: dir, HOME: dir, USERPROFILE: dir, APPDATA: dir, LOCALAPPDATA: dir,
                POWERSHELL_TELEMETRY_OPTOUT: '1', POWERSHELL_UPDATECHECK: 'Off' },
        },
    }
}

async function verifyShell (page, profile) {
    const file = name => path.join(profile.options.cwd, name)
    const written = name => fs.existsSync(file(name)) && fs.statSync(file(name)).size > 0
    await page.locator('profile-tree .sm-row').filter({ hasText: profile.name }).dblclick()
    await until(() => written('ready'), profile.name + ' startup')
    const terminal = page.locator('.xterm:visible .xterm-helper-textarea').last()
    await terminal.focus()
    const policy = fs.readFileSync(file('ready'), 'utf8')
    if (['Restricted', 'AllSigned'].includes(policy)) {
        // An unsigned bootstrap must stay unloaded under these policies. Use
        // an interactive check and leave both policy and user profiles intact.
        await page.keyboard.insertText('Test-Helpers')
        await page.keyboard.press('Enter')
        await until(() => written('blocked.txt') && fs.readFileSync(file('blocked.txt'), 'utf8').trim().includes('\n'), profile.name + ' policy check')
        assert.deepEqual(fs.readFileSync(file('blocked.txt'), 'utf8').trim().split(/\r?\n/), ['False', 'False'])
        console.log('PASS', path.basename(profile.options.command), policy, 'policy blocks both unsigned helpers')
        return false
    }
    await page.keyboard.insertText('.\\probe.ps1')
    await page.keyboard.press('Enter')
    await until(() => written('result.json'), profile.name + ' result')
    const { before, after, version } = JSON.parse(fs.readFileSync(file('result.json'), 'utf8'))
    assert.ok(before.changed.includes('UpArrow') && before.changed.includes('DownArrow'))
    assert.equal(before.up, 'HistorySearchBackward')
    assert.equal(before.down, 'HistorySearchForward')
    assert.deepEqual(after.changed, [])
    assert.equal(after.up, 'PreviousHistory')
    assert.equal(after.down, 'NextHistory')
    for (const state of [before, after]) {
        assert.equal(state.history, 'SaveNothing')
        assert.equal(state.style, 'SaveNothing')
    }
    assert.ok(!fs.existsSync(file('history.txt')) || !fs.statSync(file('history.txt')).size)
    console.log('PASS PowerShell', version, 'live prefix search, Get-GhostLineSession, Restore-GhostLineKeys and session-only history')
    return true
}

let app
try {
    const profiles = shells.map(localProfile)
    fs.writeFileSync(config, JSON.stringify({
        version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true, profiles,
        toolbox: { host: { enabled: false, pingMonitor: false } },
    }))
    app = await launchPackaged(exe ? path.resolve(exe) : path.join(src, 'node_modules/electron/dist/electron.exe'), work, {
        ...process.env, GHOSTSHELL_DEV: exe ? '' : '1', GHOSTSHELL_CONFIG_DIRECTORY: work,
        GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'), GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1',
    }, [...(exe ? [] : [path.join(src, 'app')]), '--hidden'])
    const page = await app.firstWindow()
    page.setDefaultTimeout(15000)
    await settings(page, true)
    await until(() => {
        const saved = fs.readFileSync(config, 'utf8')
        return controls.every(([, key, initial]) => new RegExp('^\\s+' + key + ': ' + !initial + '$', 'm').test(saved))
    }, 'settings written to disposable config')
    await page.reload()
    await settings(page, false)
    console.log('PASS all five GhostLine native settings, defaults, changes, persistence and reload')
    let integrated = 0
    for (const profile of profiles) {
        if (await verifyShell(page, profile)) { integrated++ }
    }
    if (!integrated) { console.log('SKIP live key restoration because all installed shells require signed scripts or block scripts') }
} finally {
    try { await app?.close() } finally {
        fs.rmSync(work, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 })
    }
}
