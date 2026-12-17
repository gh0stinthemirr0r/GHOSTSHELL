import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { bootstrapCommand, isPowerShell, quotePowerShell, withPowerShellIntegration } from '../src/powershell/launch.ts'
import { buildPowerShellScript, compactGrammar, completionData } from '../src/powershell/script.ts'

const here = path.dirname(fileURLToPath(import.meta.url))
const TEMPLATE = fs.readFileSync(path.join(here, '..', 'src', 'powershell', 'ghostshell.ps1'), 'utf8')
const OPTIONS = { prompt: true, completions: true, git: true, slowMs: 2000 }
const SCRIPT = 'C:\\Users\\me\\AppData\\Roaming\\GhostShell\\shell-integration\\ghostshell.ps1'
const LOAD = `try { . '${SCRIPT}' -Prompt -Completions -Git -SlowMs 2000 } catch { }`

describe('PowerShell integration: starting the shell', () => {
    it('recognizes PowerShell 7 and Windows PowerShell', () => {
        for (const command of ['pwsh', 'pwsh.exe', 'C:\\Program Files\\PowerShell\\7\\pwsh.exe', '"C:\\Program Files\\PowerShell\\7\\pwsh.exe"', 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', '/usr/bin/pwsh']) {
            assert.ok(isPowerShell(command), command)
        }
        for (const command of ['cmd.exe', 'bash', 'C:\\tools\\pwsh-helper.exe', 'nu.exe']) {
            assert.ok(!isPowerShell(command), command)
        }
    })

    it('quotes paths for PowerShell', () => {
        assert.equal(quotePowerShell("C:\\Users\\O'Brien\\x.ps1"), "'C:\\Users\\O''Brien\\x.ps1'")
        assert.equal(quotePowerShell('C:\\Users\\O\u2019Brien'), "'C:\\Users\\O\u2019\u2019Brien'", 'typographic quotes end strings too')
        assert.equal(bootstrapCommand(SCRIPT, { prompt: false, completions: false, git: false, slowMs: 0 }), `try { . '${SCRIPT}' } catch { }`)
    })

    it('adds the integration to interactive shells only', () => {
        // the stock PowerShell 7 and Windows PowerShell profiles
        assert.deepEqual(withPowerShellIntegration(['-nologo'], SCRIPT, OPTIONS), ['-nologo', '-NoExit', '-Command', LOAD])
        assert.deepEqual(withPowerShellIntegration([], SCRIPT, OPTIONS), ['-NoExit', '-Command', LOAD])
        // Developer PowerShell: its own command runs first
        const dev = ['-NoExit', '-NoLogo', '-Command', "& 'C:\\VS\\Launch-VsDevShell.ps1' -SkipAutomaticLocation"]
        assert.deepEqual(withPowerShellIntegration(dev, SCRIPT, OPTIONS), ['-NoExit', '-NoLogo', '-Command', `& 'C:\\VS\\Launch-VsDevShell.ps1' -SkipAutomaticLocation; ${LOAD}`])
        assert.deepEqual(withPowerShellIntegration(['-noe', '-c', 'Set-Location', 'C:\\src'], SCRIPT, OPTIONS), ['-noe', '-c', `Set-Location C:\\src; ${LOAD}`])
        // scripts, one-off commands and non-interactive sessions are left alone
        for (const args of [['-File', 'x.ps1'], ['-f', 'x.ps1'], ['-Command', 'Get-Date'], ['-c', 'exit'], ['-EncodedCommand', 'ZQA='], ['-NonInteractive'], ['-noni'], ['-NoExit', '-Command', '-'], ['-v'], ['/?']]) {
            assert.equal(withPowerShellIntegration(args, SCRIPT, OPTIONS), null, args.join(' '))
        }
    })
})

describe('PowerShell integration: completion data', () => {
    it('keeps names that differ only in case apart', () => {
        const git = compactGrammar({
            flags: { '-b': 'new branch', '-B': 'reset branch' },
            subcommands: { checkout: { description: 'Switch', args: 'git-refs', flags: { '-f': 'force' } }, init: 'Create' },
        })
        assert.deepEqual(git, {
            f: [['-b', 'new branch'], ['-B', 'reset branch']],
            s: [['checkout', { d: 'Switch', a: 'git-refs', f: [['-f', 'force']] }], ['init', { d: 'Create' }]],
        })
        const data = JSON.parse(completionData())
        assert.ok(data.c.some(([name]: [string]) => name === 'git'))
        assert.ok(data.k.includes('pods'))
        assert.ok(!completionData().includes('\n'), 'one line, inside a here-string')
    })

    it('fills the grammars into the script', () => {
        const script = buildPowerShellScript(TEMPLATE, { tool: { description: 'costs $& and $1', subcommands: { run: 'Run' } } })
        assert.ok(!script.includes('__GHOSTSHELL_'))
        assert.ok(script.includes('"d":"costs $& and $1"'), 'no replacement patterns expanded')
        assert.ok(script.includes("$commands = @('tool')"))
        assert.ok(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(TEMPLATE), 'the template is ASCII, for Windows PowerShell 5.1')
    })
})

/** A throwaway folder with a made-up git repository (no git needed) and a package.json */
function makeRepo (): string {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-pwsh-'))
    const sha = 'a'.repeat(40)
    const write = (file: string, text: string) => {
        fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true })
        fs.writeFileSync(path.join(repo, file), text)
    }
    write('.git/HEAD', 'ref: refs/heads/main\n')
    write('.git/refs/heads/main', `${sha}\n`)
    write('.git/refs/heads/feature/login', `${sha}\n`)
    write('.git/refs/remotes/origin/main', `${sha}\n`)
    write('.git/refs/remotes/origin/HEAD', 'ref: refs/remotes/origin/main\n')
    write('.git/packed-refs', `# pack-refs with: peeled fully-peeled sorted\n${sha} refs/heads/release\n${sha} refs/tags/v1.0.0\n`)
    write('.git/config', '[core]\n\tbare = false\n[remote "origin"]\n\turl = https://example.com/a.git\n[remote "upstream"]\n\turl = https://example.com/b.git\n')
    write('package.json', JSON.stringify({ name: 'demo', scripts: { build: 'tsc', 'test:unit': 'node --test' } }))
    return repo
}

/** Runs the integration in a real PowerShell (without the user's profile) and returns its report */
function runPowerShell (exe: string, custom: boolean, env: NodeJS.ProcessEnv = process.env): { report: any, console: string } | null {
    const probe = spawnSync(exe, ['-NoProfile', '-NoLogo', '-NonInteractive', '-Command', '$PSVersionTable.PSVersion.Major'], { encoding: 'utf8' })
    if (probe.error || probe.status !== 0) {
        return null
    }
    const repo = makeRepo()
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-pwsh-script-'))
    try {
        const script = path.join(dir, 'ghostshell.ps1')
        fs.writeFileSync(script, '\ufeff' + buildPowerShellScript(TEMPLATE), 'utf8')
        const args = ['-NoProfile', '-NoLogo', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(here, 'powershell-check.ps1'), '-Integration', script, '-Repo', repo]
        const run = spawnSync(exe, custom ? [...args, '-Custom'] : args, { encoding: 'utf8', env, timeout: 60_000 })
        const [consoleText, json] = (run.stdout ?? '').split('@@JSON@@')
        assert.ok(json, `no report from ${exe}: ${run.stderr || run.stdout}`)
        return { report: { ...JSON.parse(json.trim()), repo }, console: consoleText }
    } finally {
        fs.rmSync(repo, { recursive: true, force: true })
        fs.rmSync(dir, { recursive: true, force: true })
    }
}

function checkReport (result: { report: any, console: string }): void {
    const { report: r, console: out } = result
    const esc = '\x1b'
    // marks: the second prompt ends the failed command with its exit code, and both report the folder
    assert.ok(out.includes(`${esc}]133;A\x07`), 'prompt start')
    assert.ok(out.includes(`${esc}]133;D;3\x07`), 'command finished with exit code 3')
    assert.ok(out.includes(`${esc}]9;9;"${r.repo}"\x07`), 'current folder')
    assert.ok(r.first.endsWith(`${esc}]133;B\x07`) && r.failed.endsWith(`${esc}]133;B\x07`), 'command start after the prompt')

    // completion from GhostLine's grammars and the repository files
    assert.deepEqual([...r.checkout].sort(), ['feature/login', 'main', 'origin/main', 'release', 'v1.0.0'])
    assert.deepEqual(r.switchSub, ['switch'])
    assert.deepEqual(r.amend, ['--amend'])
    if (parseInt(r.version) >= 6) {
        assert.deepEqual(r.upperB, ['-B'], 'flags keep their case')
    } else {
        assert.deepEqual(r.upperB, [], 'Windows PowerShell 5.1 never hands single-dash flags to a completer')
    }
    assert.deepEqual([...r.remotes].sort(), ['origin', 'upstream'])
    assert.ok(r.add.some((f: string) => f.endsWith('package.json')), 'file names where the grammar has none')
    assert.deepEqual(r.scripts, ['build', 'test:unit'])
    assert.deepEqual(r.docker, ['compose'])
    assert.deepEqual(r.kube, ['pods'])
    assert.deepEqual(r.cargo, ['from-your-profile'], 'a completer you registered stays')
    assert.ok(r.registered.includes('git') && !r.registered.includes('cargo'))
}

describe('PowerShell integration: in PowerShell', () => {
    for (const exe of ['pwsh', ...process.platform === 'win32' ? ['powershell.exe'] : []]) {
        it('restores PSReadLine defaults, leaves custom keys alone and honors session history restrictions in ' + exe, t => {
            const result = runPowerShell(exe, false, { ...process.env, GHOSTLINE_TEST_KEYS: '1',
                GHOSTLINE_KEYS: '1', GHOSTLINE_SESSION_ONLY: '1', GHOSTLINE_REPORT_CWD: '0', GHOSTLINE_KEEP_SEARCH: '1' })
            if (!result) { t.skip(exe + ' is not installed'); return }
            const { report, console } = result
            assert.equal(report.before, 'HistorySearchBackward')
            assert.equal(report.after, 'PreviousHistory')
            assert.equal(report.custom, 'EndOfLine')
            assert.equal(report.search, 'BeginningOfLine')
            assert.equal(report.session.History, 'SaveNothing')
            assert.equal(report.changed, 0)
            assert.doesNotMatch(console, /\]9;9;/)
        })

        it(`marks, prompt and completion (${exe})`, t => {
            const result = runPowerShell(exe, false)
            if (!result) {
                t.skip(`${exe} is not installed`)
                return
            }
            checkReport(result)
            const r = result.report
            assert.equal(r.themed, true)
            assert.ok(r.first.includes('\u256d\u2500') && r.first.includes(r.repo) && r.first.includes('main'), 'NEON GRID prompt with the branch')
            assert.ok(r.failed.includes(`\x1b[1;91m${'\u276f'}`), 'red caret after a failure')
            assert.match(r.failed, /3[.,]0s/, 'how long the slow command took')
        })

        it('ordered PowerShell segments use filtered environment labels in ' + exe, t => {
            const env = { ...process.env, GHOSTLINE_PALETTE: 'ascii', GHOSTLINE_SEGMENTS: 'venv,kube,shell,path,failure',
                VIRTUAL_ENV: '/tmp/ops', KUBE_CONTEXT: 'lab', KUBE_NAMESPACE: 'routers' }
            const result = runPowerShell(exe, false, env)
            if (!result) { t.skip(exe + ' is not installed'); return }
            assert.match(result.report.first, /^venv ops \| k8s lab\/routers \| PS \| /)
            assert.match(result.report.failed, /FAIL/)
            assert.doesNotMatch(result.report.first, /main/)
        })

        it(`keeps your own prompt (${exe})`, t => {
            const result = runPowerShell(exe, true)
            if (!result) {
                t.skip(`${exe} is not installed`)
                return
            }
            checkReport(result)
            assert.equal(result.report.themed, false)
            assert.equal(result.report.first, 'custom:True > \x1b]133;B\x07')
            assert.equal(result.report.failed, 'custom:False > \x1b]133;B\x07', 'your prompt still sees the failure')
        })
    }
})
