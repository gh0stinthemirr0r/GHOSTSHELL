import * as fs from 'fs'
import * as path from 'path'
import { Updater, type Fetcher } from 'tuf-js'
import { compare } from 'compare-versions'

/** The packaged root authenticates the first refresh. tuf-js retains verified
 * metadata between launches, checks role thresholds, expiry and rollback, and
 * verifies the exact local installer against the signed target. */
export async function verifyUpdate (file: string, version: string, installed: string, metadataURL: URL, storage: string, root: string, fetcher?: Fetcher): Promise<void> {
    const name = path.basename(file)
    if (process.platform !== 'win32' || metadataURL.protocol !== 'https:' ||
        compare(version, installed, '<=') || name !== `ghostshell-${version}-setup-${process.arch}.exe`) {
        throw new Error('Update does not match the platform, architecture or a newer application version')
    }
    await fs.promises.mkdir(storage, { recursive: true, mode: 0o700 })
    try {
        await fs.promises.copyFile(root, path.join(storage, 'root.json'), fs.constants.COPYFILE_EXCL)
    } catch (error) {
        if (error.code !== 'EEXIST') { throw error }
    }
    // Refresh a disposable copy. A crash while tuf-js writes a metadata file must
    // not corrupt the last trusted root or reset the client's rollback floor.
    const previous = path.join(storage, 'current')
    const id = await fs.promises.readFile(previous, 'utf8').catch(e => { if (e.code !== 'ENOENT') { throw e }; return '' })
    if (id && !/^set-[\w-]+$/.test(id)) { throw new Error('Invalid update metadata cache') }
    const stage = await fs.promises.mkdtemp(path.join(storage, 'set-'))
    let committed = false
    try {
        const source = id ? path.join(storage, id) : storage
        for (const filename of await fs.promises.readdir(source)) {
            if (/^[\w.%+-]+\.json$/.test(filename)) {
                await fs.promises.copyFile(path.join(source, filename), path.join(stage, filename))
            }
        }
        const updater = new Updater({ metadataDir: stage, metadataBaseUrl: metadataURL.href, fetcher })
        await updater.refresh()
        const target = await updater.getTargetInfo(name)
        if (!target || !target.hashes.sha256) { throw new Error('Update missing from signed release metadata') }
        await target.verify(fs.createReadStream(file))
        const pointer = stage + '.tmp'
        await fs.promises.writeFile(pointer, path.basename(stage), { flag: 'wx', mode: 0o600 })
        await fs.promises.rename(pointer, previous)
        committed = true
        if (id) { await fs.promises.rm(path.join(storage, id), { recursive: true, force: true }).catch(() => {}) }
    } finally {
        if (!committed) { await fs.promises.rm(stage, { recursive: true, force: true }) }
    }
}
