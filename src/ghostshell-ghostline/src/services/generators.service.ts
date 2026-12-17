import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Injectable } from '@angular/core'
import { ConfigService, ProfilesService } from 'ghostshell-core'
import { CompletionItem } from '../engine/completion'
import { ArgGenerator, KUBE_RESOURCES } from '../engine/grammars'

export interface GitInfo {
    /** branch name, or short commit for a detached HEAD */
    head: string
    detached: boolean
    gitDir: string
    commonDir: string
}

function withTimeout<T> (promise: Promise<T>, ms: number, fallback: T): Promise<T> {
    return Promise.race([promise, new Promise<T>(resolve => setTimeout(() => resolve(fallback), ms))])
}

async function readText (file: string): Promise<string | null> {
    try {
        return await fs.promises.readFile(file, 'utf-8')
    } catch {
        return null
    }
}

async function listRefs (dir: string, prefix = ''): Promise<string[]> {
    let items: fs.Dirent[] = []
    try {
        items = await fs.promises.readdir(dir, { withFileTypes: true })
    } catch {
        return []
    }
    const out: string[] = []
    for (const item of items) {
        if (item.isDirectory()) {
            out.push(...await listRefs(path.join(dir, item.name), `${prefix}${item.name}/`))
        } else {
            out.push(prefix + item.name)
        }
    }
    return out
}

/**
 * Dynamic completion generators (F-403-R02/R07) and prompt segments (F-408-R01).
 * Git data is read straight from the repository files (no git process), with a
 * time budget so typing never waits on a slow disk.
 */
@Injectable({ providedIn: 'root' })
export class GeneratorsService {
    private gitCache = new Map<string, { at: number, info: GitInfo | null }>()

    constructor (
        private config: ConfigService,
        private profiles: ProfilesService,
    ) { }

    private get gitTimeoutMs (): number {
        return this.config.store.ghostline?.prompt?.gitTimeoutMs ?? 150
    }

    async generate (generator: ArgGenerator, cwd: string | null): Promise<CompletionItem[]> {
        switch (generator) {
            case 'git-branches': return this.gitRefs(cwd, ['heads'])
            case 'git-refs': return this.gitRefs(cwd, ['heads', 'remotes', 'tags'])
            case 'git-remotes': return this.gitRemotes(cwd)
            case 'npm-scripts': return this.npmScripts(cwd)
            case 'ssh-hosts': return this.sshHosts()
            case 'kube-resources': return KUBE_RESOURCES.map(r => ({ insert: r, label: r, kind: 'value' }))
            default: return []
        }
    }

    // ------------------------------------------------------------------- git

    async gitInfo (cwd: string | null): Promise<GitInfo | null> {
        if (!cwd) {
            return null
        }
        const cached = this.gitCache.get(cwd.toLowerCase())
        if (cached && Date.now() - cached.at < 2000) {
            return cached.info
        }
        const info = await withTimeout(this.findGit(cwd), this.gitTimeoutMs, cached?.info ?? null)
        this.gitCache.set(cwd.toLowerCase(), { at: Date.now(), info })
        if (this.gitCache.size > 100) {
            this.gitCache.delete(this.gitCache.keys().next().value!)
        }
        return info
    }

    private async findGit (cwd: string): Promise<GitInfo | null> {
        let dir = cwd
        for (let depth = 0; depth < 64; depth++) {
            const dotGit = path.join(dir, '.git')
            let stat: fs.Stats | null = null
            try {
                stat = await fs.promises.stat(dotGit)
            } catch { }
            if (stat) {
                let gitDir = dotGit
                if (stat.isFile()) {
                    // worktree / submodule: "gitdir: <path>"
                    const m = /^gitdir:\s*(.+)$/m.exec(await readText(dotGit) ?? '')
                    if (!m) {
                        return null
                    }
                    gitDir = path.resolve(dir, m[1].trim())
                }
                const common = (await readText(path.join(gitDir, 'commondir')))?.trim()
                const commonDir = common ? path.resolve(gitDir, common) : gitDir
                const head = (await readText(path.join(gitDir, 'HEAD')))?.trim() ?? ''
                const ref = /^ref:\s*refs\/heads\/(.+)$/.exec(head)
                return {
                    head: ref ? ref[1] : head.slice(0, 7),
                    detached: !ref,
                    gitDir,
                    commonDir,
                }
            }
            const parent = path.dirname(dir)
            if (parent === dir) {
                return null
            }
            dir = parent
        }
        return null
    }

    private async gitRefs (cwd: string | null, kinds: ('heads'|'remotes'|'tags')[]): Promise<CompletionItem[]> {
        const info = await this.gitInfo(cwd)
        if (!info) {
            return []
        }
        const work = async () => {
            const refs = new Set<string>()
            for (const kind of kinds) {
                for (const ref of await listRefs(path.join(info.commonDir, 'refs', kind))) {
                    refs.add(`${kind}/${ref}`)
                }
            }
            const packed = await readText(path.join(info.commonDir, 'packed-refs')) ?? ''
            for (const line of packed.split('\n')) {
                const m = /^[0-9a-f]{40,64} refs\/(heads|remotes|tags)\/(.+)$/.exec(line.trim())
                if (m && kinds.includes(m[1] as any)) {
                    refs.add(`${m[1]}/${m[2]}`)
                }
            }
            const items: CompletionItem[] = []
            for (const ref of refs) {
                const [kind, ...rest] = ref.split('/')
                const name = rest.join('/')
                if (name.endsWith('/HEAD')) {
                    continue
                }
                items.push({
                    insert: name,
                    label: name,
                    kind: kind === 'tags' ? 'value' : 'branch',
                    description: kind === 'heads' ? (name === info.head ? 'current branch' : 'branch') : kind === 'remotes' ? 'remote branch' : 'tag',
                })
            }
            return items
        }
        return withTimeout(work(), this.gitTimeoutMs * 2, [])
    }

    private async gitRemotes (cwd: string | null): Promise<CompletionItem[]> {
        const info = await this.gitInfo(cwd)
        if (!info) {
            return []
        }
        const config = await readText(path.join(info.commonDir, 'config')) ?? ''
        const items: CompletionItem[] = []
        const re = /\[remote "([^"]+)"\]([^[]*)/g
        let m: RegExpExecArray | null = null
        while ((m = re.exec(config)) !== null) {
            const url = /url\s*=\s*(.+)/.exec(m[2])?.[1]?.trim()
            items.push({ insert: m[1], label: m[1], kind: 'remote', description: url })
        }
        return items
    }

    // ------------------------------------------------------------------- npm

    private async npmScripts (cwd: string | null): Promise<CompletionItem[]> {
        let dir = cwd
        while (dir) {
            const text = await readText(path.join(dir, 'package.json'))
            if (text) {
                try {
                    const scripts: Record<string, string> = JSON.parse(text).scripts ?? {}
                    return Object.entries(scripts).map(([name, command]) => ({
                        insert: name, label: name, kind: 'script' as const, description: String(command).slice(0, 80),
                    }))
                } catch {
                    return []
                }
            }
            const parent = path.dirname(dir)
            dir = parent === dir ? null : parent
        }
        return []
    }

    // ------------------------------------------------------------------- ssh

    /** SSH hosts from GHOSTSHELL profiles (F-403-R07) and ~/.ssh/config */
    async sshHosts (): Promise<CompletionItem[]> {
        const items: CompletionItem[] = []
        try {
            for (const profile of await this.profiles.getProfiles()) {
                if (profile.type === 'ssh' && profile.options?.host) {
                    const user = profile.options.user ? `${profile.options.user}@` : ''
                    items.push({ insert: user + profile.options.host, label: user + profile.options.host, kind: 'host', description: `profile: ${profile.name}` })
                }
            }
        } catch { }
        const sshConfig = await readText(path.join(os.homedir(), '.ssh', 'config')) ?? ''
        for (const line of sshConfig.split('\n')) {
            const m = /^\s*Host\s+(.+)$/i.exec(line)
            if (m) {
                for (const host of m[1].split(/\s+/)) {
                    if (host && !/[*?!]/.test(host)) {
                        items.push({ insert: host, label: host, kind: 'host', description: '~/.ssh/config' })
                    }
                }
            }
        }
        return items
    }
}
