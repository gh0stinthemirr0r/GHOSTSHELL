import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as os from 'node:os'
import { interactivePowerShell, keyPlan, writeIntegrationFiles } from '../src/engine/nativeKeys.ts'

test('PowerShell bootstrap skips positional scripts, encoded commands and ambiguous shell arguments', () => {
    assert.equal(interactivePowerShell([]), true)
    assert.equal(interactivePowerShell(['-NoLogo', '-NoProfile']), true)
    assert.equal(interactivePowerShell(['-NoExit', '-NoLogo', '-Command', "& 'fixture.ps1'"]), true)
    for (const args of [['test.ps1'], ['-File', 'test.ps1'], ['--noninteractive'], ['-noni'], ['-ec', 'fixture'],
        ['-Command', 'Get-Date'], ['-NoExit', '-Command', '-'], ['-NoExit', '-c', 'test', 'other'], ['-NoExit', '-c', 'a\nb']]) {
        assert.equal(interactivePowerShell(args), false)
    }
})

test('generated startup files are content-addressed, checked per launch and never followed through redirected folders', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-startup-'))
    const config = path.join(tmp, 'config.yaml')
    const script = { 'ghostshell.ps1': 'fixture' }
    try {
        const dir = await writeIntegrationFiles(config, script)
        assert.ok(dir)
        assert.equal(await writeIntegrationFiles(config, script), dir)
        assert.notEqual(await writeIntegrationFiles(config, { 'ghostshell.ps1': 'new fixture' }), dir)
        const file = path.join(dir, 'ghostshell.ps1')
        fs.writeFileSync(file, 'changed')
        assert.equal(await writeIntegrationFiles(config, script), null)
        assert.equal(fs.readFileSync(file, 'utf8'), 'changed')
        fs.writeFileSync(file, 'fixture')
        fs.writeFileSync(path.join(dir, '.zlogin'), 'extra')
        assert.equal(await writeIntegrationFiles(config, script), null)
        assert.equal(await writeIntegrationFiles(config, { '../unrelated': 'ignored' }), null)
        const other = path.join(tmp, 'other')
        const testRoot = path.join(tmp, 'test')
        fs.mkdirSync(other)
        fs.mkdirSync(testRoot)
        fs.symlinkSync(other, path.join(testRoot, 'shell-integration'), process.platform === 'win32' ? 'junction' : 'dir')
        assert.equal(await writeIntegrationFiles(path.join(testRoot, 'config.yaml'), script), null)
        assert.deepEqual(fs.readdirSync(other), [])
    } finally { fs.rmSync(tmp, { recursive: true, force: true }) }
})

test('native key plans preserve scripts, file overrides, vi keymaps and unrecognized WSL invocations', () => {
    const plan = (command: string, args: string[] = [], env = {}) => keyPlan({ command, args, env }, '/sample')
    for (const shell of ['bash','zsh','fish','nu','wsl.exe']) {
        assert.equal(plan(shell, ['-c', 'hello']), null)
        assert.equal(plan(shell, ['./script']), null)
        assert.equal(keyPlan({ command: shell, args: [], env: {}, promptMode: 'native' }, '/test'), null)
    }
    assert.equal(plan('bash', [], { INPUTRC: '/mine' }), null)
    assert.equal(plan('zsh', [], { ZDOTDIR: '/custom' }), null)
    assert.equal(plan('wsl.exe', ['--exec','bash']), null)
    assert.equal(plan('wsl.exe', ['-d', 'Ubuntu-24.04', '--cd', '~'], { WSLENV: 'TEST/u' })?.env.WSLENV, 'TEST/u:INPUTRC/pu')
    assert.match(plan('/bin/zsh', ['--login'])!.files['.zshrc'], /unset ZDOTDIR.*\n.*\.zshrc[\s\S]+bindkey -lL main[\s\S]+bindkey -M emacs/)
    assert.match(plan('/bin/fish')!.args[1], /history-search-backward/)
    assert.match(plan('nu.exe')!.args[1], /history_menu/)
})

test('interactive Bash loads Readline bindings without writing the user profile', t => {
    const exe = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash'
    if (!fs.existsSync(exe)) { return t.skip('Bash unavailable') }
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gs readline '))
    try {
        const plan = keyPlan({ command: exe, args: ['--login','-i'], env: {} }, tmp.replace(/\\/g,'/'))!
        fs.writeFileSync(plan.env.INPUTRC, plan.files.inputrc)
        const run = spawnSync(exe, ['--noprofile','--norc','-i','-c','bind -q history-search-backward'], {
            encoding: 'utf8', env: { ...process.env, HOME: tmp, ...plan.env, HISTFILE: '/dev/null', TERM: 'xterm' }, timeout: 15000,
        })
        assert.equal(run.status, 0, run.stderr)
        assert.match(run.stdout, /\\e\[A/)
        assert.equal(fs.existsSync(path.join(tmp,'.inputrc')), false)
    } finally { fs.rmSync(tmp, { recursive: true, force: true }) }
})

test('session history and lifecycle are independent of recall and never emit command text', () => {
    const options = { keys: false, marks: true, sessionHistory: true }
    const plan = (command: string, args: string[] = [], env = {}) => keyPlan({ command, args, env }, '/tmp/gs', options)
    const bash = plan('bash')!
    assert.equal(bash.env.INPUTRC, undefined)
    assert.equal(bash.env.HISTFILE, '/dev/null')
    assert.equal(plan('bash', [], { INPUTRC: 'custom' })?.env.HISTFILE, '/dev/null')
    assert.equal(plan('bash', [], { PROMPT_COMMAND: 'mine' })?.env.PROMPT_COMMAND, 'mine')
    assert.equal(plan('bash', ['--rcfile', '/tmp/rc']), null)
    assert.equal(plan('wsl.exe'), null)
    assert.match(plan('zsh')!.files['.zshrc'], /fc -p/)
    assert.ok(plan('fish')!.args.includes('--private'))
    assert.ok(plan('nu')!.args.includes('--no-history'))
    for (const command of ['bash','zsh','fish','nu']) {
        const full = keyPlan({ command, args: [], env: {} }, '/tmp/gs', { ...options, keys: true, keepSearch: true })!
        const data = JSON.stringify(full)
        assert.doesNotMatch(data, /BASH_COMMAND|commandline|accept-line|preexec.*argv|\\C-r|history -[arw]|executehostcommand|HISTCONTROL|PS1=/i)
        assert.match(data, /133/)
        assert.equal(keyPlan({ command, args: [], env: {}, promptMode: 'starship' }, '/tmp/gs', options), null)
    }
    for (const args of [['-d Ubuntu'], ['-d','-e'], ['--cd ~'], ['-d','Ubuntu','--exec','bash']]) {
        assert.equal(keyPlan({ command: 'wsl.exe', args, env: {} }, '/tmp/gs'), null)
    }
    assert.equal(keyPlan({ command: 'wsl.exe', args: [], env: { WSLENV: 'X/u:Inputrc/pu' } }, '/tmp/gs'), null)
})

function fixture (name: string, exe: string, body: (plan: NonNullable<ReturnType<typeof keyPlan>>, env: NodeJS.ProcessEnv, tmp: string) => void) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-native-'))
    const home = tmp.replace(/\\/g, '/')
    const mount = name === 'bash' ? '/' : '/cygdrive/'
    const posix = process.platform === 'win32' ? home.replace(/^([A-Z]):/i, (_, letter) => mount + letter.toLowerCase()) : home
    const hooks = path.join(tmp, 'hooks')
    try {
        fs.mkdirSync(hooks)
        const plan = keyPlan({ command: name, args: [], env: {} }, posix + '/hooks', { keys: true, marks: true, sessionHistory: true })!
        for (const [file, content] of Object.entries(plan.files)) { fs.writeFileSync(path.join(hooks, file), content) }
        const env = { ...process.env, ...plan.env, HOME: posix, USERPROFILE: tmp, APPDATA: tmp, LOCALAPPDATA: tmp, XDG_CONFIG_HOME: posix,
            XDG_DATA_HOME: posix, XDG_CACHE_HOME: posix, TERM: 'xterm', PATH: path.dirname(exe) + path.delimiter + process.env.PATH }
        body(plan, env, tmp)
    } finally { fs.rmSync(tmp, { recursive: true, force: true }) }
}

test('interactive Bash preserves custom bindings and reports status without the line', t => {
    const exe = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash'
    if (!fs.existsSync(exe)) { return t.skip('Bash unavailable') }
    fixture('bash', exe, (plan, env, tmp) => {
        const custom = '"\\e[A": beginning-of-line\n'
        fs.writeFileSync(path.join(tmp, '.inputrc'), custom)
        const run = spawnSync(exe, ['--noprofile', '--norc', '-i'], { env, cwd: tmp, input: 'bind -q beginning-of-line\nfalse\nexit 0\n', encoding: 'utf8', timeout: 15000 })
        assert.equal(run.status, 0, run.stderr)
        if (process.platform === 'win32') { assert.match(run.stderr, /\x1b\]133;C\x07/) }
        assert.match(run.stdout, /\\e\[A/)
        assert.match(run.stdout, /\x1b\]133;D;1\x07/)
        assert.doesNotMatch(run.stdout, /false/)
        assert.equal(fs.readFileSync(path.join(tmp, '.inputrc'), 'utf8'), custom)
        assert.equal(fs.existsSync(path.join(tmp, '.bash_history')), false)
    })
})

for (const name of ['zsh', 'nu', 'fish']) {
    test(name + ' verifies session-only hooks in an isolated optional runtime', t => {
        const exe = process.env['GHOSTSHELL_TEST_' + name.toUpperCase()]
        if (!exe) { return t.skip('Set the test runtime path for ' + name) }
        fixture(name, exe, (plan, env, tmp) => {
            const run = (args: string[]) => spawnSync(exe, args, { cwd: tmp, env, encoding: 'utf8', timeout: 15000 })
            if (name === 'nu') {
                const cmd = plan.args.at(-1) + '; print ($env.config.keybindings | where name == ghostline_history | length); print $nu.history-enabled; print $env.config.shell_integration.osc133'
                const check = run(['--no-config-file', '--no-history', '-c', cmd])
                assert.equal(check.status, 0, check.stderr)
                assert.match(check.stdout, /1\s+false\s+true/)
                const vi = run(['--no-config-file', '--no-history', '-c', "$env.config.edit_mode = 'vi'; " + cmd])
                assert.equal(vi.status, 0, vi.stderr)
                assert.match(vi.stdout, /0\s+false\s+true/)
            } else if (name === 'zsh') {
                const check = run(['-i', '-c', 'bindkey "^[[A"; __gs_before; false; __gs_after; [[ -z $ZDOTDIR && -z $HISTFILE ]]'])
                assert.equal(check.status, 0, check.stderr)
                assert.match(check.stdout, /history-beginning-search-backward/)
                assert.match(check.stdout, /\x1b\]133;C\x07\x1b\]133;D;1\x07\x1b\]133;A\x07/)
                fs.writeFileSync(path.join(tmp,'.zshrc'), 'bindkey -v\n')
                const vi = run(['-i', '-c', 'bindkey -lL main; bindkey -M emacs "^[[A"'])
                assert.match(vi.stdout, /viins main/)
                assert.doesNotMatch(vi.stdout, /history-beginning-search-backward/)
                fs.writeFileSync(path.join(tmp,'.zshrc'), 'bindkey -e\nbindkey "^[[A" beginning-of-line\n')
                const custom = run(['-i', '-c', 'bindkey "^[[A"'])
                assert.match(custom.stdout, /beginning-of-line/)
            } else {
                const check = run(['--no-config', '--init-command', 'set -g fish_key_bindings fish_default_key_bindings', ...plan.args,
                    '-c', 'bind --user -M default \\eh; __gs_before; false; __gs_after; __gs_prompt; set -q fish_private_mode'])
                assert.equal(check.status, 0, check.stderr)
                assert.match(check.stdout, /history-search-backward/)
                assert.match(check.stdout, /\x1b\]133;C\x07\x1b\]133;D;1\x07\x1b\]133;A\x07/)
                const vi = run(['--no-config', '--init-command', 'set -g fish_key_bindings fish_vi_key_bindings', ...plan.args,
                    '-c', 'bind --user -M default \\eh 2>/dev/null; or true'])
                assert.equal(vi.status, 0, vi.stderr)
                assert.doesNotMatch(vi.stdout, /history-search-backward/)
            }
        })
    })
}
