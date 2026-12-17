/** Sample scripts written to the scripts folder the first time it is opened (F-508) */
export const SAMPLE_SCRIPTS: Record<string, string> = {
    'hello.js': `// @name Hello GHOSTSHELL
// @description Shows a notification and lists the open terminals
// @permissions sessions

export default async function run () {
    const open = await gs.sessions.list()
    gs.log(\`\${open.length} terminals open\`, open.map(t => t.title))
    gs.ui.notify(\`Hello from a script: \${open.length} terminals open\`)
}
`,
    'save-output.js': `// @name Save command output
// @description Runs a command in the focused terminal and saves what it prints
// @permissions sessions, fs:~/Documents/GHOSTSHELL/Captures
// @param command "Command to run" dir

export default async function run () {
    const s = await gs.sessions.active()
    if (!s) {
        throw new Error('Focus a terminal first')
    }
    const output = await s.capture(gs.params.command)
    const stamp = new Date().toISOString().replace(/[:.]/g, '-')
    const file = \`~/Documents/GHOSTSHELL/Captures/\${stamp}.txt\`
    await gs.fs.write(file, output)
    gs.ui.notify(\`Saved \${output.split('\\n').length} lines to \${file}\`)
}
`,
    'disk-check.js': `// @name Disk check
// @description Connects to every SSH profile in a folder and reports file systems over 90% full
// @permissions sessions
// @param folder "Profile folder" Linux

export default async function run () {
    const hosts = (await gs.sessions.find({ group: gs.params.folder })).filter(p => p.type === 'ssh')
    if (!hosts.length) {
        return 'No SSH profiles in that folder'
    }
    let warnings = 0
    for (const profile of hosts) {
        const s = await gs.sessions.open(profile)
        await s.waitFor(/[$#] ?$/, { timeoutMs: 20000 })
        const out = await s.capture('df -hP', { prompt: /[$#] ?$/ })
        const full = out.split('\\n').filter(line => /\\b(9\\d|100)%/.test(line))
        if (full.length) {
            warnings++
            gs.ui.notify(\`\${profile.name}: \${full.length} file system(s) over 90%\`, { level: 'warning' })
        }
        gs.log(profile.name, full.length ? full : 'ok')
        await s.close()
    }
    return \`\${hosts.length} hosts checked, \${warnings} with warnings\`
}
`,
    'cisco-backup.js': `// @name Cisco config backup
// @description Saves the focused Cisco IOS running configuration in an encrypted GhostVault recording
// @permissions sessions

export default async function run () {
    const s = await gs.sessions.active()
    if (!s) {
        throw new Error('Focus a Cisco session first')
    }
    await s.sendLine('terminal length 0')
    await s.waitFor(/#\\s*$/)
    const config = await s.capture('show running-config', { prompt: /\\n[\\w.-]+#\\s*$/, timeoutMs: 60000 })
    const stamp = new Date().toISOString().replace(/[:.]/g, '-')
    if (await gs.evidence.save(\`Cisco-\${stamp}.cfg\`, config)) {
        gs.ui.notify('Encrypted configuration saved')
    }
}
`,
    'answer-login.js': `// @name Answer a login prompt
// @description Waits for login/password prompts in the focused session and answers them (the password is asked for, never stored)
// @permissions sessions
// @param user "User name" admin

export default async function run () {
    const s = await gs.sessions.active()
    const first = await s.waitForAny([/login:\\s*$/i, /username:\\s*$/i, /password:\\s*$/i], { timeoutMs: 30000 })
    if (first.index < 2) {
        await s.sendLine(gs.params.user)
        await s.waitFor(/password:\\s*$/i)
    }
    const password = await gs.ui.prompt('Password', '', { secret: true })
    if (password === null) {
        return 'Cancelled'
    }
    await s.sendLine(password)
}
`,
    'alert-on-errors.js': `// @name Alert on errors
// @description Watches the focused session for 20 minutes and notifies on lines with ERROR or FATAL
// @permissions sessions

export default async function run () {
    const s = await gs.sessions.active()
    let alerts = 0
    s.onData(text => {
        for (const line of text.split('\\n')) {
            if (/\\b(ERROR|FATAL)\\b/.test(line)) {
                alerts++
                gs.ui.notify(line.trim().slice(0, 140), { level: 'warning' })
            }
        }
    })
    await gs.clock.sleep(20 * 60 * 1000)
    return \`\${alerts} alerts\`
}
`,
}
