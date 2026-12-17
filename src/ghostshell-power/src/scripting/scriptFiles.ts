import * as path from 'path'
import { homedir } from 'os'
import { randomUUID } from 'crypto'
import { ServedDirectory } from 'russh'
import { Permission } from './manifest'

const MAX_READ = 10 * 1024 * 1024

/** The filesystem root is trusted. Descend one directory at a time so a
 * junction replacing a grant (or any ancestor) cannot redirect its handle.
 * The worker only sees the final capability. */
function pinDirectory (root: string): ServedDirectory {
    const volume = path.parse(root).root
    let directory = new ServedDirectory(volume)
    for (const segment of root.slice(volume.length).split(path.sep).filter(Boolean)) {
        const parent = directory
        try {
            directory = parent.ensureDirectory(segment)
        } finally {
            parent.close()
        }
    }
    return directory
}

export class ScriptFiles {
    private grants = new Map<string, ServedDirectory>()

    constructor (permissions: Permission[]) {
        try {
            for (const permission of permissions) {
                if (permission.startsWith('fs:')) {
                    const name = permission.slice(3)
                    if (!path.isAbsolute(name) || /^(?:\\\\[?.]\\|\/\/)/.test(name)) {
                        throw new Error('Script file permissions require an absolute folder')
                    }
                    const root = path.resolve(name)
                    if (!this.grants.has(root)) {
                        this.grants.set(root, pinDirectory(root))
                    }
                }
            }
        } catch (error) {
            this.close()
            throw error
        }
    }

    close (): void {
        for (const directory of this.grants.values()) {
            directory.close()
        }
        this.grants.clear()
    }

    private target (name: string): { directory: ServedDirectory, relative: string } {
        const resolved = path.resolve(/^~[\\/]/.test(name) ? path.join(homedir(), name.slice(2)) : name)
        for (const [root, directory] of this.grants) {
            const relative = path.relative(root, resolved)
            if (relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)) {
                return { directory, relative: relative || '.' }
            }
        }
        throw new Error(`No fs permission for ${resolved}`)
    }

    async read (name: string): Promise<string> {
        const { directory, relative } = this.target(name)
        const file = directory.openFile(relative)
        try {
            if (file.size > MAX_READ) {
                throw new Error('File too large (over 10 MB)')
            }
            const chunks: Buffer[] = []
            let total = 0
            while (total <= MAX_READ) {
                const chunk = await file.readChunk(65536)
                if (!chunk.length) {
                    return Buffer.concat(chunks).toString('utf8')
                }
                total += chunk.length
                chunks.push(Buffer.from(chunk))
            }
            throw new Error('File too large (over 10 MB)')
        } finally {
            file.close()
        }
    }

    async write (name: string, text: string, append: boolean): Promise<void> {
        const { directory, relative } = this.target(name)
        if (relative === '.') {
            throw new Error('A file name is required')
        }
        const parent = directory.ensureDirectory(path.dirname(relative))
        const file = path.basename(relative)
        const data = Buffer.from(text)
        try {
            if (append) {
                await parent.append(file, data)
            } else {
                await parent.persist(file, '.ghostshell-upload-' + randomUUID(), data)
            }
        } finally {
            parent.close()
        }
    }

    list (name: string): string[] {
        const { directory, relative } = this.target(name)
        return directory.list(relative).map(e => e.directory ? e.name + '/' : e.name)
    }
}
