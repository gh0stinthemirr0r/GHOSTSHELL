import * as fs from 'node:fs/promises'
import * as path from 'node:path'
import { once } from 'node:events'
import { spawn } from 'node:child_process'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { chromium } from 'playwright-core'

// Packaged applications fuse off the main-process inspector. Attach exclusively
// to Chromium's ephemeral loopback endpoint in the disposable browser profile.
export async function launchPackaged (exe, work, env, args = []) {
    const child = spawn(exe, [...args, '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=0'], {
        env, windowsHide: true, stdio: 'ignore',
    })
    const exited = once(child, 'exit')
    let browser
    try {
        const until = Date.now() + 30000
        while (Date.now() < until && child.exitCode === null) {
            const port = await fs.readFile(path.join(work, 'profile', 'DevToolsActivePort'), 'utf8').catch(() => '')
            if (port) {
                browser = await chromium.connectOverCDP('http://127.0.0.1:' + port.split(/\r?\n/)[0])
                break
            }
            await new Promise(resolve => setTimeout(resolve, 150))
        }
        if (!browser) { throw new Error('Packaged Chromium automation endpoint unavailable (exit ' + child.exitCode + ', signal ' + child.signalCode + ')') }
        const context = browser.contexts()[0]
        return {
            acceptObserver: async () => {
                const command = [
                    'Add-Type -AssemblyName UIAutomationClient',
                    '$root = [Windows.Automation.AutomationElement]::RootElement',
                    '$scope = [Windows.Automation.TreeScope]',
                    '$predicate = [Windows.Automation.PropertyCondition]',
                    `$proc = $predicate::new([Windows.Automation.AutomationElement]::ProcessIdProperty, [int]${child.pid})`,
                    "$name = $predicate::new([Windows.Automation.AutomationElement]::NameProperty, 'Open observer')",
                    '$until = [DateTime]::UtcNow.AddSeconds(15)',
                    'while ([DateTime]::UtcNow -lt $until) { foreach ($win in $root.FindAll($scope::Children,$proc)) { $button = $win.FindFirst($scope::Descendants,$name); if ($button) { $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke(); exit 0 } }; Start-Sleep -Milliseconds 150 }',
                    "throw 'Could not find observer consent button in the disposable test process'",
                ].join('\n')
                try {
                    await promisify(execFile)('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(command, 'utf16le').toString('base64')], { windowsHide: true, timeout: 20000 })
                } catch (error) { throw new Error('Native observer consent failed: ' + error.stderr) }
            },
            firstWindow: async () => context.pages()[0] || context.waitForEvent('page'),
            waitForEvent: (_event, options) => context.waitForEvent('page', options),
            on: () => {},
            isolated: async page => {
                const cdp = await context.newCDPSession(page)
                const contexts = []
                cdp.on('Runtime.executionContextCreated', ({ context }) => contexts.push(context))
                await cdp.send('Runtime.enable')
                const world = contexts.find(ctx => ctx.name === 'Electron Isolated Context')
                if (!world) { throw new Error('Packaged Electron isolated workbench unavailable') }
                return async (fn, arg) => {
                    const expression = '(' + fn.toString() + ')(' + (arg === undefined ? '' : JSON.stringify(arg)) + ')'
                    const { result, exceptionDetails } = await cdp.send('Runtime.evaluate', {
                        contextId: world.id, expression, returnByValue: true, awaitPromise: true,
                    })
                    if (exceptionDetails) { throw new Error(exceptionDetails.exception?.description || exceptionDetails.text) }
                    return result.value
                }
            },
            close: async () => { await browser.close(); child.kill(); await exited },
        }
    } catch (error) {
        await browser?.close()
        child.kill()
        await exited
        throw error
    }
}
