// From src, run node scripts/driver/reference-acceptance.mjs [path/to/packaged/executable]
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { launchPackaged } from './packaged-security.mjs'

const src = fileURLToPath(new URL('../../', import.meta.url))
const exe = process.argv[2]
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gs-pane-test-'))
const win = process.platform === 'win32'
let app
try {
    const profiles = ['Writer', 'Reference'].map((name, i) => ({
        name: 'Pane test ' + name, id: 'local:review-fixture-' + i, type: 'local',
        options: {
            command: win ? process.env.ComSpec : '/bin/sh', args: win ? ['/D', '/Q'] : ['-i'], cwd: work,
            shellType: win ? 'cmd' : null, promptMode: 'native',
            env: { HOME: work, USERPROFILE: work, HISTFILE: win ? 'NUL' : '/dev/null', GHOSTLINE: '0' },
        },
    }))
    fs.writeFileSync(path.join(work, 'config.yaml'), JSON.stringify({
        version: 7, enableWelcomeTab: true, recoverTabs: false, showProfileTree: true, profiles,
        ghostline: { mode: 'off', history: { privateMode: true } }, toolbox: { host: { enabled: false, pingMonitor: false } },
        hotkeys: { 'command-selector': ['Ctrl-Shift-P'] },
    }))
    app = await launchPackaged(exe ? path.resolve(exe) : path.join(src, 'node_modules/electron/dist/electron.exe'), work, {
        ...process.env, GHOSTSHELL_DEV: exe ? '' : '1', GHOSTSHELL_CONFIG_DIRECTORY: work,
        GHOSTSHELL_USER_DATA_DIRECTORY: path.join(work, 'profile'), GHOSTSHELL_BUNDLED_PLUGINS_ONLY: '1',
    }, [...(exe ? [] : [path.join(src,'app')]), '--hidden'])
    const page = await app.firstWindow()
    page.setDefaultTimeout(12000)
    const errors = []
    page.on('pageerror', e => { errors.push(e.message.slice(0, 180)); console.error(errors.at(-1)) })
    await page.waitForSelector('profile-tree .sm-row', { timeout: 60000 })
    const run = await app.isolated(page)
    assert.equal(await run(() => require('@electron/remote').getCurrentWindow().isVisible()), false)
    const open = async profile => {
        const search = page.locator('profile-tree input[placeholder*="Search name"]')
        await search.fill(profile.name)
        await page.locator('profile-tree .sm-row').filter({ hasText: profile.name }).first().dblclick()
        await page.waitForTimeout(1200)
        await page.locator('.xterm:visible').last().click()
    }
    const writable = page.locator('.reference-strip[data-mode=writable]:visible')
    const readonly = page.locator('.reference-strip[data-mode=reference]:visible')
    const type = async (name, expected) => {
        const file = path.join(work, name)
        await page.keyboard.type('echo yes > "' + file + '"')
        await page.keyboard.press('Enter')
        await page.waitForTimeout(400)
        for (let i = 0; expected && !fs.existsSync(file) && i < 24; i++) { await page.waitForTimeout(100) }
        assert.equal(fs.existsSync(file), expected, name)
    }
    await open(profiles[0])
    await page.keyboard.press('Control+Shift+F8')
    await writable.waitFor()
    await type('writer.txt', true)
    await open(profiles[1])
    await readonly.waitFor()
    await type('blocked.txt', false)
    await readonly.getByText('Allow here').click()
    await writable.waitFor()
    assert.match(await writable.innerText(), /Pane test Reference/)
    await page.locator('.xterm:visible').last().click()
    await type('transferred.txt', true)
    assert.equal(fs.existsSync(path.join(work, 'blocked.txt')), false)
    await writable.getByText('Exit mode').click()
    await writable.waitFor({ state: 'detached' })
    await page.keyboard.press('Control+Shift+P')
    await page.locator('.modal-body input[autofocus]').fill('Session access')
    await page.locator('.modal-body .list-group-item').filter({ hasText: 'Session access' }).first().click()
    const records = page.locator('session-review-tab article')
    await records.nth(1).waitFor()
    assert.equal(await records.count(), 2)
    assert.equal(await records.getByText('End session', { exact: true }).count(), 2)
    assert.equal(await records.getByText('Observer · None', { exact: true }).count(), 2)
    await records.first().locator('input').fill('INC-TEST')
    await records.first().getByText('Link', { exact: true }).click()
    await page.locator('session-review-tab summary').click()
    await page.locator('session-review-tab details').getByText(/Link incident · Completed/).waitFor()
    assert.equal(await records.nth(1).locator('input').inputValue(), '')
    assert.deepEqual(errors, [])
    console.log('PASS hidden local terminals, input rejection, transfer, exit, session review, observer status, incident link and local audit')
} finally {
    await app?.close()
    fs.rmSync(work, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
