import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { complete, commonPrefix, matchRank, CompletionContext, DirEntry } from '../src/engine/completion.ts'

const FS: Record<string, DirEntry[]> = {
    'c:\\work': [
        { name: 'src', isDir: true },
        { name: 'scripts', isDir: true },
        { name: 'Program Files', isDir: true },
        { name: 'package.json', isDir: false },
        { name: 'build.cmd', isDir: false },
        { name: '.git', isDir: true },
    ],
    'c:\\work\\src': [
        { name: 'main.ts', isDir: false },
        { name: 'models', isDir: true },
    ],
    'c:\\users\\me': [
        { name: 'Documents', isDir: true },
    ],
}

function ctx (overrides: Partial<CompletionContext> = {}): CompletionContext {
    return {
        cwd: 'C:\\work',
        env: { USERPROFILE: 'C:\\Users\\me', PATH: 'x', PATHEXT: '.EXE;.CMD' },
        aliases: { gs: 'git status $*' },
        executables: () => [
            { name: 'git', file: 'C:\\Git\\cmd\\git.exe' },
            { name: 'gitk', file: 'C:\\Git\\cmd\\gitk.exe' },
            { name: 'notepad', file: 'C:\\Windows\\notepad.exe' },
        ],
        readdir: async dir => {
            const entries = FS[dir.toLowerCase().replace(/\\$/, '')]
            if (!entries) {
                throw new Error('ENOENT ' + dir)
            }
            return entries
        },
        generate: async generator => generator === 'git-branches' || generator === 'git-refs'
            ? [{ insert: 'main', label: 'main', kind: 'branch' }, { insert: 'feature/x', label: 'feature/x', kind: 'branch' }]
            : [],
        matching: 'substring',
        pathExt: ['.exe', '.cmd'],
        homedir: 'C:\\Users\\me',
        ...overrides,
    }
}

const labels = async (line: string, cursor = line.length, c = ctx()) => (await complete(line, cursor, c)).items.map(i => i.label)

describe('GhostLine completion', () => {
    it('completes commands from aliases, built-ins and PATH', async () => {
        assert.deepEqual(await labels('gi'), ['git', 'gitk'])
        const all = await labels('g')
        assert.equal(all[0], 'gs') // alias first
        assert.ok(all.includes('goto'))
        assert.deepEqual(await labels('note'), ['notepad'])
    })

    it('completes git subcommands with descriptions, then branches', async () => {
        const result = await complete('git ch', 6, ctx())
        assert.deepEqual(result.items.map(i => i.label), ['checkout', 'cherry-pick'])
        assert.ok(result.items[0].description)
        assert.deepEqual(await labels('git checkout '), ['feature/x', 'main'])
        assert.deepEqual(await labels('git checkout ma'), ['main'])
    })

    it('completes flags for built-ins and grammars', async () => {
        assert.ok((await labels('dir /')).includes('/s'))
        assert.ok((await labels('git commit --am')).includes('--amend'))
    })

    it('completes files and directories relative to the working directory', async () => {
        const result = await complete('type s', 6, ctx())
        assert.deepEqual(result.items.map(i => i.insert), ['scripts\\', 'src\\'])
        assert.equal(result.items[0].keepOpen, true)
        // directories are listed before files
        assert.deepEqual(await labels('type src\\m'), ['models\\', 'main.ts'])
        assert.deepEqual(await labels('cd s'), ['scripts\\', 'src\\'])
    })

    it('limits cd to directories and hides dot files by default', async () => {
        assert.deepEqual(await labels('cd '), ['Program Files\\', 'scripts\\', 'src\\'])
        assert.ok((await labels('cd .')).includes('.git\\'))
    })

    it('quotes paths with spaces', async () => {
        const result = await complete('cd Pro', 6, ctx())
        assert.equal(result.items[0].insert, '"Program Files\\')
    })

    it('expands environment variables for lookups but keeps them in the text', async () => {
        const result = await complete('cd %USERPROFILE%\\Doc', 20, ctx())
        assert.equal(result.items[0].insert, '%USERPROFILE%\\Documents\\')
    })

    it('completes environment variable names', async () => {
        const result = await complete('echo %USERP', 11, ctx())
        assert.equal(result.items[0].insert, '%USERPROFILE%')
    })

    it('completes executables and directories for path-like commands', async () => {
        assert.deepEqual(await labels('.\\b'), ['build.cmd'])
    })

    it('completes redirection targets as files', async () => {
        assert.deepEqual(await labels('dir > pa'), ['package.json'])
    })

    it('ranks prefix matches above substring matches', () => {
        assert.equal(matchRank('checkout', 'check', 'substring'), 0)
        assert.equal(matchRank('Checkout', 'check', 'substring'), 1)
        assert.equal(matchRank('git-checkout', 'check', 'substring'), 2)
        assert.equal(matchRank('git-checkout', 'check', 'prefix'), -1)
        assert.equal(matchRank('kubectl', 'kbc', 'fuzzy'), 3)
    })

    it('computes the shared prefix of candidates', () => {
        assert.equal(commonPrefix([
            { insert: 'checkout', label: '', kind: 'subcommand' },
            { insert: 'cherry-pick', label: '', kind: 'subcommand' },
        ]), 'che')
        assert.equal(commonPrefix([
            { insert: '"Program Files\\', label: '', kind: 'dir' },
            { insert: '"Program Data\\', label: '', kind: 'dir' },
        ]), '"Program ')
    })
})
