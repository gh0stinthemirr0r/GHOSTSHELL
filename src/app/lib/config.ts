import * as fs from 'fs'
import * as path from 'path'
import * as yaml from 'js-yaml'
import { createHash } from 'crypto'
import { writeFile, writeFileSync } from 'atomically'


export const configPath = path.join(process.env.GHOSTSHELL_CONFIG_DIRECTORY!, 'config.yaml')
const legacyConfigPath = path.join(process.env.GHOSTSHELL_CONFIG_DIRECTORY!, '../terminus', 'config.yaml')
// GHOSTSHELL is a Tabby fork: on first run, adopt an existing Tabby configuration
// (profiles, hotkeys, schemes) so switching is instant (F-907 migration).
const tabbyConfigPath = path.join(process.env.GHOSTSHELL_CONFIG_DIRECTORY!, '../tabby', 'config.yaml')


const options = { encoding: 'utf8' as const, mode: 0o600, fsync: true, fsyncWait: true }

// An empty SQLite transaction holds an OS-backed writer lock across the revision
// check and both atomic replacements. A crash releases the lock without a stale PID.
function acquireConfigLock (): () => void {
    fs.mkdirSync(path.dirname(configPath), { recursive: true, mode: 0o700 })
    const { DatabaseSync } = (process as any).getBuiltinModule('node:sqlite')
    const db = new DatabaseSync(configPath + '.writer.sqlite')
    try {
        db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE')
    } catch {
        db.close()
        throw new Error('Configuration is busy in another process. Reload and retry.')
    }
    return () => db.close()
}

function flushConfigDirectory (): void {
    if (process.platform === 'win32') { return }
    const fd = fs.openSync(path.dirname(configPath), 'r')
    try { fs.fsyncSync(fd) } finally { fs.closeSync(fd) }
}

export function migrateConfig (): void {
    // Import once. A later edit in an older terminal must never replace an active vault.
    if (fs.existsSync(configPath) || (!fs.existsSync(tabbyConfigPath) && !fs.existsSync(legacyConfigPath))) { return }
    const release = acquireConfigLock()
    try {
        if (fs.existsSync(configPath)) { return }
        const source = fs.existsSync(tabbyConfigPath) ? tabbyConfigPath : legacyConfigPath
        let data = fs.readFileSync(source, 'utf8')
        if (source === tabbyConfigPath) { data = data.replace(/local:cmd-clink/g, 'local:cmd-ghostline') }
        const parsed = yaml.load(data)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) { throw new Error('Invalid legacy configuration') }
        writeFileSync(configPath, data, options)
        if (source === tabbyConfigPath) { writeFileSync(configPath + '.imported-from-tabby', tabbyConfigPath, options) }
        flushConfigDirectory()
    } finally { release() }
}

export function loadConfig (): any {
    migrateConfig()

    if (fs.existsSync(configPath)) {
        return yaml.load(fs.readFileSync(configPath, 'utf8'))
    } else {
        return {}
    }
}

const digest = (content: string) => createHash('sha256').update(content).digest('hex')
let pendingConfigWrite = Promise.resolve()

export function saveConfig (content: string, expected?: string): Promise<void> {
    const operation = pendingConfigWrite.then(() => persistConfig(content, expected))
    pendingConfigWrite = operation.catch(() => undefined)
    return operation
}

async function persistConfig (content: string, expected?: string): Promise<void> {
    const data = yaml.load(content) as any
    if (!data || typeof data !== 'object' || Array.isArray(data) || (data.encrypted && !data.vault)) {
        throw new Error('Refusing an incomplete configuration')
    }
    if (data.configSync?.token) {
        throw new Error('Store the sync credential in the OS credential store before saving configuration')
    }
    const release = acquireConfigLock()
    try {
        const current = fs.existsSync(configPath) ? await fs.promises.readFile(configPath, 'utf8') : ''
        if (digest(current) !== (expected ?? digest(''))) { throw new Error('Configuration changed on disk. Reload and review the change again.') }
        // A crash between files must not leave a retired plaintext token in the backup.
        await writeFile(configPath + '.backup', content, options)
        flushConfigDirectory()
        if (await fs.promises.readFile(configPath + '.backup', 'utf8') !== content) {
            throw new Error('Configuration backup verification failed')
        }
        await writeFile(configPath, content, options)
        flushConfigDirectory()
        if (await fs.promises.readFile(configPath, 'utf8') !== content) {
            throw new Error('Configuration verification failed. Reload before making more changes.')
        }
    } finally { release() }
}

/**
 * Settings that have to apply before an encrypted configuration can be read (GhostVault is
 * still locked at startup), kept beside config.yaml in plain text. Nothing secret goes here.
 */
const startupSettingsPath = path.join(process.env.GHOSTSHELL_CONFIG_DIRECTORY!, 'startup-settings.json')

export interface StartupSettings {
    /** Settings → Security → HTTPS, as last applied */
    tlsPolicy?: string
}

export function loadStartupSettings (): StartupSettings {
    try {
        const settings = JSON.parse(fs.readFileSync(startupSettingsPath, 'utf8'))
        return typeof settings?.tlsPolicy === 'string' ? { tlsPolicy: settings.tlsPolicy } : {}
    } catch {
        return {}
    }
}

export async function saveStartupSettings (settings: StartupSettings): Promise<void> {
    await writeFile(startupSettingsPath, JSON.stringify(settings, null, 2) + '\n', { encoding: 'utf8' })
}
