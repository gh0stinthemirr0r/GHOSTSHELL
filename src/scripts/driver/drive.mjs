#!/usr/bin/env node
/**
 * GHOSTSHELL dev-build driver (F-005 harness seed).
 *
 * Launches the dev build (GHOSTSHELL_DEV=1, plugins from the working tree) through
 * Playwright's Electron support and runs a list of steps given as arguments:
 *
 *   node scripts/driver/drive.mjs wait:app-root sleep:2000 ss:01-home "type:echo hi" press:Enter ss:02 quit
 *
 * Steps:
 *   wait:<css>        wait for a selector (15 s)
 *   sleep:<ms>        pause
 *   ss:<name>         screenshot -> $SCREENSHOT_DIR/<name>.png (default: ./screenshots)
 *   click:<css>       DOM click on a selector
 *   click-text:<txt>  DOM click on the first button/link/tab containing the text
 *   mouse:<css>@x,y   real mouse click at a fraction of the element's box (default @0.5,0.5)
 *   keydown:<key>     hold a key (e.g. Control) until keyup:<key>
 *   type:<text>       keyboard.type
 *   press:<key>       keyboard.press (e.g. Enter, Control+Shift+P)
 *   eval:<js>         evaluate in the renderer and print the JSON result; dev builds expose
 *                     Angular's `ng` API, e.g. ng.getComponent(document.querySelector('app-root')).config.
 *                     Code that changes the UI should run inside Angular's zone:
 *                     ng.getInjector(...).get(require('@angular/core').NgZone).run(() => ...)
 *   main-eval:<js>    evaluate in the main process, e.g. process.getBuiltinModule('tls').DEFAULT_ECDH_CURVE
 *   size:<W>x<H>      resize and center the main window
 *   quit              close the app
 *
 * GHOSTSHELL_DRIVER_CONFIG_DIR=<dir> runs against an isolated config + Electron profile.
 */
import { _electron as electron } from 'playwright-core'
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as url from 'node:url'

const here = path.dirname(url.fileURLToPath(import.meta.url))
const SRC = path.resolve(here, '..', '..')
const APP = path.join(SRC, 'app')
const SHOTS = path.resolve(process.env.SCREENSHOT_DIR ?? path.join(SRC, 'screenshots'))
fs.mkdirSync(SHOTS, { recursive: true })

const exe = process.platform === 'win32'
    ? path.join(SRC, 'node_modules', 'electron', 'dist', 'electron.exe')
    : path.join(SRC, 'node_modules', 'electron', 'dist', 'electron')

const app = await electron.launch({
    executablePath: exe,
    args: [APP],
    cwd: SRC,
    env: {
        ...process.env,
        GHOSTSHELL_DEV: '1',
        // GHOSTSHELL_DRIVER_CONFIG_DIR isolates both config.yaml and the Electron profile
        // (tab recovery lives in local storage), so runs do not accumulate restored tabs
        ...process.env.GHOSTSHELL_DRIVER_CONFIG_DIR ? {
            GHOSTSHELL_CONFIG_DIRECTORY: process.env.GHOSTSHELL_DRIVER_CONFIG_DIR,
            GHOSTSHELL_USER_DATA_DIRECTORY: path.join(process.env.GHOSTSHELL_DRIVER_CONFIG_DIR, 'profile'),
        } : {},
    },
    timeout: 60_000,
})

app.on('console', msg => {
    if (process.env.DRIVER_VERBOSE || msg.type() === 'error') {
        console.log(`[renderer:${msg.type()}]`, msg.text().slice(0, 300))
    }
})

const page = await app.firstWindow()
page.on('console', msg => {
    if (process.env.DRIVER_VERBOSE || ['error', 'warning'].includes(msg.type())) {
        console.log(`[page:${msg.type()}]`, msg.text().slice(0, 600))
    }
})
page.on('pageerror', err => console.log('[page:exception]', err.message.slice(0, 600)))
await page.waitForLoadState('domcontentloaded')
console.log('window:', await page.title())

const STEP_TIMEOUT_MS = parseInt(process.env.DRIVER_STEP_TIMEOUT ?? '30000')
const withTimeout = (p, label) => Promise.race([
    p,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`timed out after ${STEP_TIMEOUT_MS} ms: ${label}`)), STEP_TIMEOUT_MS)),
])

const steps = process.argv.slice(2)
for (const step of steps) {
    try {
        await withTimeout(runStep(step), step)
    } catch (e) {
        console.log('step failed:', step, '-', e.message)
        if (e.message.startsWith('timed out')) {
            break
        }
    }
}
await app.close().catch(() => null)
process.exit(0)

async function runStep (step) {
    const i = step.indexOf(':')
    const cmd = i < 0 ? step : step.slice(0, i)
    const arg = i < 0 ? '' : step.slice(i + 1)
    {
        switch (cmd) {
            case 'wait':
                await page.waitForSelector(arg, { timeout: 15_000 })
                console.log('found', arg)
                break
            case 'sleep':
                await page.waitForTimeout(parseInt(arg) || 1000)
                break
            case 'ss': {
                const f = path.join(SHOTS, `${arg || Date.now()}.png`)
                await page.screenshot({ path: f })
                console.log('screenshot', f)
                break
            }
            case 'click':
                console.log('click', arg, await page.evaluate(s => {
                    const el = document.querySelector(s)
                    if (!el) {
                        return 'NOT_FOUND'
                    }
                    el.click()
                    return 'OK'
                }, arg))
                break
            case 'click-text':
                console.log('click-text', arg, await page.evaluate(t => {
                    const els = [...document.querySelectorAll('button, a, [role="button"], .nav-link, .list-group-item')]
                    const el = els.find(e => e.textContent?.trim() === t) ?? els.find(e => e.textContent?.includes(t))
                    if (!el) {
                        return 'NOT_FOUND'
                    }
                    el.click()
                    return 'OK ' + el.tagName
                }, arg))
                break
            case 'mouse': {
                // mouse:<css>@<fx>,<fy> — a real mouse click at a fraction of the element's box
                const [selector, fraction = '0.5,0.5'] = arg.split('@')
                const [fx, fy] = fraction.split(',').map(Number)
                const box = await page.locator(selector).first().boundingBox()
                if (!box) {
                    console.log('mouse', selector, 'NOT_FOUND')
                    break
                }
                const x = box.x + box.width * fx
                const y = box.y + box.height * fy
                await page.mouse.click(x, y)
                console.log('mouse', selector, Math.round(x), Math.round(y))
                break
            }
            case 'keydown':
                await page.keyboard.down(arg)
                break
            case 'keyup':
                await page.keyboard.up(arg)
                break
            case 'type':
                await page.keyboard.type(arg, { delay: 25 })
                break
            case 'press':
                await page.keyboard.press(arg)
                break
            case 'eval':
                console.log('eval =>', JSON.stringify(await (await app.browserWindow(page)).evaluate(
                    (win, code) => win.webContents.executeJavaScriptInIsolatedWorld(999, [{ code }]), arg)))
                break
            case 'main-eval':
                // main process (bundled: use process.getBuiltinModule for Node modules)
                console.log('main-eval =>', JSON.stringify(await app.evaluate((_electron, code) => eval(code), arg)))
                break
            case 'size': {
                const [w, h] = arg.split('x').map(n => parseInt(n))
                await app.evaluate(({ BrowserWindow }, [width, height]) => {
                    const win = BrowserWindow.getAllWindows()[0]
                    win.unmaximize()
                    win.setSize(width, height)
                    win.center()
                }, [w, h])
                break
            }
            case 'quit':
                await app.close()
                process.exit(0)
                break
            default:
                console.log('unknown step', step)
        }
    }
}
