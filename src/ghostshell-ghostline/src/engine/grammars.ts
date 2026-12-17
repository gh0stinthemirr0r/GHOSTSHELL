/**
 * Built-in completion grammars for popular CLIs (F-403-R02/R03).
 * A grammar node lists subcommands, flags and a generator for positional arguments.
 * Descriptions are GHOSTSHELL's own wording.
 */

export type ArgGenerator =
    | 'files' | 'dirs' | 'executables' | 'none'
    | 'git-branches' | 'git-remotes' | 'git-refs'
    | 'npm-scripts' | 'ssh-hosts' | 'kube-resources'

export interface Grammar {
    subcommands?: Record<string, string | Grammar>
    flags?: Record<string, string>
    args?: ArgGenerator
    description?: string
}

const sub = (description: string, extra: Omit<Grammar, 'description'> = {}): Grammar => ({ description, ...extra })

const GIT: Grammar = {
    flags: { '--version': 'Print the git version', '--help': 'Show help', '-C': 'Run as if started in <path>' },
    subcommands: {
        add: sub('Stage file contents', { args: 'files', flags: { '-A': 'Stage all changes', '-p': 'Pick hunks interactively', '-u': 'Stage tracked files only', '-n': 'Dry run' } }),
        bisect: 'Binary-search the commit that introduced a bug',
        blame: sub('Show who last changed each line', { args: 'files' }),
        branch: sub('List, create or delete branches', { args: 'git-branches', flags: { '-a': 'List local and remote branches', '-d': 'Delete a merged branch', '-D': 'Force delete a branch', '-m': 'Rename a branch', '-r': 'List remote branches', '-v': 'Show last commit', '--show-current': 'Print the current branch' } }),
        checkout: sub('Switch branches or restore files', { args: 'git-refs', flags: { '-b': 'Create and switch to a new branch', '-B': 'Create/reset and switch', '--': 'Restore paths', '-f': 'Discard local changes' } }),
        'cherry-pick': sub('Apply commits from elsewhere', { args: 'git-refs' }),
        clean: sub('Remove untracked files', { flags: { '-n': 'Dry run', '-f': 'Force', '-d': 'Include directories', '-x': 'Include ignored files' } }),
        clone: sub('Copy a repository into a new directory', { args: 'none', flags: { '--depth': 'Shallow clone depth', '--branch': 'Check out this branch', '--recurse-submodules': 'Clone submodules too' } }),
        commit: sub('Record staged changes', { args: 'files', flags: { '-m': 'Message', '-a': 'Stage tracked changes first', '--amend': 'Rewrite the previous commit', '--no-verify': 'Skip hooks', '-s': 'Add Signed-off-by', '-S': 'GPG-sign the commit' } }),
        config: sub('Get and set options', { flags: { '--global': 'User-wide settings', '--local': 'Repository settings', '--list': 'List all settings', '--unset': 'Remove a setting' } }),
        diff: sub('Show changes', { args: 'git-refs', flags: { '--staged': 'Compare the index with HEAD', '--stat': 'Summary only', '--name-only': 'File names only', '--word-diff': 'Word-level diff' } }),
        fetch: sub('Download objects and refs', { args: 'git-remotes', flags: { '--all': 'Fetch all remotes', '--prune': 'Remove deleted remote branches', '--tags': 'Fetch all tags' } }),
        grep: 'Search tracked files',
        init: 'Create an empty repository',
        log: sub('Show commit history', { args: 'git-refs', flags: { '--oneline': 'One line per commit', '--graph': 'Draw the branch graph', '-n': 'Limit the number of commits', '--stat': 'Show changed files', '-p': 'Show patches', '--author': 'Filter by author', '--since': 'Commits newer than a date' } }),
        merge: sub('Join histories', { args: 'git-refs', flags: { '--no-ff': 'Always create a merge commit', '--squash': 'Squash into one change', '--abort': 'Abort a conflicted merge', '--continue': 'Continue after resolving' } }),
        mv: sub('Move or rename tracked files', { args: 'files' }),
        pull: sub('Fetch and integrate', { args: 'git-remotes', flags: { '--rebase': 'Rebase instead of merge', '--ff-only': 'Fast-forward only', '--all': 'Fetch all remotes' } }),
        push: sub('Update remote refs', { args: 'git-remotes', flags: { '-u': 'Set upstream', '--force-with-lease': 'Force, but only over what you fetched', '-f': 'Force', '--tags': 'Push tags', '--delete': 'Delete a remote ref' } }),
        rebase: sub('Reapply commits on top of another base', { args: 'git-refs', flags: { '-i': 'Interactive', '--continue': 'Continue after resolving', '--abort': 'Abort', '--onto': 'New base' } }),
        reflog: 'Show where refs have pointed',
        remote: sub('Manage remotes', {
            args: 'git-remotes',
            subcommands: { add: 'Add a remote', remove: 'Remove a remote', rename: 'Rename a remote', 'set-url': 'Change a remote URL', '-v': 'List remotes with URLs', prune: 'Remove stale tracking branches' },
        }),
        reset: sub('Reset HEAD to a state', { args: 'git-refs', flags: { '--soft': 'Keep index and working tree', '--mixed': 'Keep the working tree', '--hard': 'Discard all changes' } }),
        restore: sub('Restore working tree files', { args: 'files', flags: { '--staged': 'Unstage', '--source': 'Restore from a commit' } }),
        revert: sub('Create commits that undo others', { args: 'git-refs' }),
        rm: sub('Remove tracked files', { args: 'files', flags: { '--cached': 'Keep the file on disk', '-r': 'Recursive' } }),
        show: sub('Show objects', { args: 'git-refs' }),
        stash: sub('Shelve local changes', {
            subcommands: { push: 'Stash changes', pop: 'Apply and drop the latest stash', apply: 'Apply a stash', list: 'List stashes', drop: 'Delete a stash', show: 'Show a stash', clear: 'Delete all stashes' },
        }),
        status: sub('Show the working tree status', { flags: { '-s': 'Short format', '-b': 'Show the branch', '--ignored': 'Show ignored files' } }),
        submodule: sub('Manage submodules', { subcommands: { update: 'Check out recorded commits', init: 'Initialize submodules', add: 'Add a submodule', status: 'Show submodule status', foreach: 'Run a command in each submodule' } }),
        'switch': sub('Switch branches', { args: 'git-branches', flags: { '-c': 'Create and switch', '-C': 'Create/reset and switch', '--detach': 'Detach HEAD' } }),
        tag: sub('Create, list or delete tags', { flags: { '-a': 'Annotated tag', '-d': 'Delete a tag', '-l': 'List tags', '-m': 'Message' } }),
        worktree: sub('Manage linked working trees', { subcommands: { add: 'Create a worktree', list: 'List worktrees', remove: 'Remove a worktree', prune: 'Clean up stale worktrees' } }),
    },
}

const NPM: Grammar = {
    subcommands: {
        install: sub('Install dependencies or a package', { flags: { '-D': 'Save as dev dependency', '-g': 'Install globally', '--save-exact': 'Pin the exact version' } }),
        i: 'Install dependencies or a package',
        ci: 'Clean install from the lockfile',
        run: sub('Run a package script', { args: 'npm-scripts' }),
        'run-script': sub('Run a package script', { args: 'npm-scripts' }),
        test: 'Run the test script',
        start: 'Run the start script',
        init: 'Create a package.json',
        uninstall: 'Remove a package',
        update: 'Update packages',
        outdated: 'List outdated packages',
        publish: 'Publish the package',
        pack: 'Create a tarball',
        audit: 'Check dependencies for vulnerabilities',
        ls: 'List installed packages',
        exec: 'Run a command from a package',
        version: 'Bump the package version',
        link: 'Symlink a package folder',
        login: 'Log in to the registry',
        config: 'Manage npm configuration',
    },
}

const YARN: Grammar = {
    args: 'npm-scripts',
    subcommands: {
        add: sub('Add a dependency', { flags: { '-D': 'Dev dependency', '--exact': 'Pin the exact version' } }),
        install: 'Install all dependencies',
        remove: 'Remove a dependency',
        run: sub('Run a package script', { args: 'npm-scripts' }),
        upgrade: 'Upgrade dependencies',
        why: 'Explain why a package is installed',
        workspace: 'Run a command in a workspace',
        workspaces: 'Workspace commands',
        test: 'Run the test script',
        start: 'Run the start script',
        build: 'Run the build script',
        dlx: 'Run a package without installing it',
    },
}

const DOCKER: Grammar = {
    subcommands: {
        build: sub('Build an image', { args: 'dirs', flags: { '-t': 'Name and tag', '-f': 'Dockerfile path', '--no-cache': 'Do not use the cache', '--platform': 'Target platform' } }),
        compose: sub('Multi-container apps', { subcommands: { up: 'Create and start services', down: 'Stop and remove services', ps: 'List services', logs: 'Show service logs', build: 'Build services', pull: 'Pull service images', restart: 'Restart services', exec: 'Run a command in a service' } }),
        exec: sub('Run a command in a running container', { flags: { '-it': 'Interactive with a TTY', '-u': 'User', '-w': 'Working directory', '-e': 'Environment variable' } }),
        images: 'List images',
        inspect: 'Show low-level information',
        logs: sub('Show container logs', { flags: { '-f': 'Follow', '--tail': 'Number of lines', '--since': 'Since timestamp' } }),
        network: 'Manage networks',
        ps: sub('List containers', { flags: { '-a': 'Include stopped containers', '-q': 'IDs only' } }),
        pull: 'Download an image',
        push: 'Upload an image',
        rm: sub('Remove containers', { flags: { '-f': 'Force', '-v': 'Remove volumes' } }),
        rmi: 'Remove images',
        run: sub('Create and run a container', { flags: { '-it': 'Interactive with a TTY', '-d': 'Detached', '--rm': 'Remove when it exits', '-p': 'Publish a port', '-v': 'Bind a volume', '-e': 'Environment variable', '--name': 'Container name' } }),
        start: 'Start containers',
        stop: 'Stop containers',
        system: sub('Manage Docker', { subcommands: { prune: 'Remove unused data', df: 'Show disk usage', info: 'System information' } }),
        volume: 'Manage volumes',
        login: 'Log in to a registry',
    },
}

const KUBECTL: Grammar = {
    flags: { '-n': 'Namespace', '--context': 'Kubeconfig context', '-A': 'All namespaces', '-o': 'Output format' },
    subcommands: {
        apply: sub('Apply configuration from a file', { flags: { '-f': 'File or directory', '-k': 'Kustomization directory' } }),
        get: sub('Display resources', { args: 'kube-resources', flags: { '-o': 'Output format (wide, yaml, json)', '-w': 'Watch', '-A': 'All namespaces', '-l': 'Label selector' } }),
        describe: sub('Show resource details', { args: 'kube-resources' }),
        'delete': sub('Delete resources', { args: 'kube-resources', flags: { '-f': 'File', '--force': 'Force' } }),
        logs: sub('Print container logs', { flags: { '-f': 'Follow', '-c': 'Container', '--tail': 'Number of lines', '-p': 'Previous instance' } }),
        exec: sub('Run a command in a container', { flags: { '-it': 'Interactive with a TTY', '-c': 'Container' } }),
        'port-forward': 'Forward local ports to a pod',
        config: sub('Modify kubeconfig', { subcommands: { 'get-contexts': 'List contexts', 'use-context': 'Switch context', 'current-context': 'Show the current context', view: 'Show merged kubeconfig' } }),
        rollout: sub('Manage rollouts', { subcommands: { status: 'Rollout status', restart: 'Restart a rollout', undo: 'Roll back', history: 'Rollout history' } }),
        scale: 'Set a new replica count',
        top: sub('Resource usage', { subcommands: { pods: 'Pod usage', nodes: 'Node usage' } }),
        create: 'Create a resource',
        edit: sub('Edit a resource', { args: 'kube-resources' }),
    },
}

const WINGET: Grammar = {
    subcommands: {
        install: sub('Install a package', { flags: { '--id': 'Package ID', '-e': 'Exact match', '--silent': 'Silent install', '--scope': 'user or machine' } }),
        search: 'Find packages',
        list: 'List installed packages',
        upgrade: sub('Upgrade packages', { flags: { '--all': 'Upgrade everything', '--include-unknown': 'Include unknown versions' } }),
        uninstall: 'Remove a package',
        show: 'Show package details',
        source: 'Manage sources',
        'export': 'Export installed packages',
        'import': 'Install packages from a file',
        settings: 'Open settings',
    },
}

const DOTNET: Grammar = {
    subcommands: {
        'new': 'Create a project from a template',
        build: 'Build a project',
        run: 'Build and run a project',
        test: 'Run tests',
        publish: 'Publish for deployment',
        restore: 'Restore dependencies',
        clean: 'Clean build outputs',
        add: sub('Add a package or reference', { subcommands: { 'package': 'Add a NuGet package', reference: 'Add a project reference' } }),
        remove: 'Remove a package or reference',
        sln: 'Manage solution files',
        tool: 'Manage .NET tools',
        watch: 'Run with file watching',
        format: 'Format code',
    },
}

const CARGO: Grammar = {
    subcommands: {
        build: sub('Compile the package', { flags: { '--release': 'Optimized build', '--target': 'Target triple' } }),
        run: sub('Build and run', { flags: { '--release': 'Optimized build', '--bin': 'Binary to run' } }),
        test: 'Run tests',
        check: 'Check for errors without building',
        clippy: 'Run lints',
        fmt: 'Format the code',
        doc: 'Build documentation',
        'new': 'Create a new package',
        init: 'Create a package in this directory',
        add: 'Add a dependency',
        update: 'Update dependencies',
        bench: 'Run benchmarks',
        publish: 'Publish to crates.io',
        install: 'Install a binary',
    },
}

const PIP: Grammar = {
    subcommands: {
        install: sub('Install packages', { flags: { '-r': 'Requirements file', '-U': 'Upgrade', '-e': 'Editable install', '--user': 'Install for this user' } }),
        uninstall: 'Remove packages',
        list: 'List installed packages',
        freeze: 'Output installed packages',
        show: 'Show package details',
        download: 'Download packages',
        check: 'Verify dependencies',
    },
}

const WSL: Grammar = {
    flags: {
        '-d': 'Run a specific distribution',
        '-e': 'Run a command without a shell',
        '-u': 'Run as a user',
        '--cd': 'Starting directory',
        '-l': 'List distributions',
        '--list': 'List distributions',
        '--install': 'Install a distribution',
        '--shutdown': 'Stop all distributions',
        '--status': 'Show WSL status',
        '--update': 'Update WSL',
        '--set-default': 'Set the default distribution',
        '--unregister': 'Remove a distribution',
    },
}

const GH: Grammar = {
    subcommands: {
        pr: sub('Pull requests', { subcommands: { create: 'Open a pull request', list: 'List pull requests', view: 'Show a pull request', checkout: 'Check out a pull request', merge: 'Merge a pull request', status: 'Your pull requests', diff: 'Show the diff' } }),
        issue: sub('Issues', { subcommands: { create: 'Open an issue', list: 'List issues', view: 'Show an issue', close: 'Close an issue', status: 'Your issues' } }),
        repo: sub('Repositories', { subcommands: { clone: 'Clone a repository', create: 'Create a repository', view: 'Show a repository', fork: 'Fork a repository' } }),
        run: sub('Workflow runs', { subcommands: { list: 'List runs', view: 'Show a run', watch: 'Watch a run', rerun: 'Rerun a run' } }),
        auth: sub('Authentication', { subcommands: { login: 'Log in', logout: 'Log out', status: 'Show auth status' } }),
        release: 'Releases',
        workflow: 'Workflows',
        api: 'Make an API request',
    },
}

const SSH: Grammar = {
    args: 'ssh-hosts',
    flags: {
        '-p': 'Port', '-i': 'Identity file', '-L': 'Local port forward', '-R': 'Remote port forward',
        '-D': 'SOCKS proxy', '-J': 'Jump host', '-A': 'Forward the agent', '-v': 'Verbose', '-N': 'No remote command',
        '-o': 'Option', '-l': 'Login name', '-t': 'Force a TTY',
    },
}

const CODE: Grammar = {
    args: 'files',
    flags: { '-n': 'New window', '-r': 'Reuse the window', '-d': 'Diff two files', '-g': 'Go to file:line', '--wait': 'Wait for the files to close' },
}

const PYTHON: Grammar = {
    args: 'files',
    flags: { '-m': 'Run a module', '-c': 'Run a string', '-V': 'Version', '-i': 'Interactive after running', '-u': 'Unbuffered output' },
}

export const GRAMMARS: Record<string, Grammar> = {
    git: GIT,
    npm: NPM,
    pnpm: { ...NPM },
    yarn: YARN,
    docker: DOCKER,
    kubectl: KUBECTL,
    winget: WINGET,
    dotnet: DOTNET,
    cargo: CARGO,
    pip: PIP,
    pip3: PIP,
    wsl: WSL,
    gh: GH,
    ssh: SSH,
    scp: { args: 'ssh-hosts', flags: { '-r': 'Recursive', '-P': 'Port', '-i': 'Identity file' } },
    sftp: { args: 'ssh-hosts', flags: { '-P': 'Port', '-i': 'Identity file' } },
    code: CODE,
    python: PYTHON,
    py: PYTHON,
}

export const KUBE_RESOURCES = [
    'pods', 'services', 'deployments', 'replicasets', 'statefulsets', 'daemonsets', 'jobs', 'cronjobs',
    'configmaps', 'secrets', 'ingresses', 'nodes', 'namespaces', 'events', 'persistentvolumes',
    'persistentvolumeclaims', 'serviceaccounts', 'roles', 'rolebindings', 'endpoints', 'all',
]

/**
 * Resolve the grammar node for `command args...`. `positionalAfter` counts positional
 * arguments typed after the deepest matched subcommand: when it is 0, subcommands of
 * that node are still on offer.
 */
export function resolveGrammar (command: string, args: string[]): { node: Grammar, positionalAfter: number } | null {
    const name = command.replace(/\.(exe|cmd|bat|com)$/i, '').toLowerCase()
    if (!Object.prototype.hasOwnProperty.call(GRAMMARS, name)) {
        return null
    }
    let node = GRAMMARS[name]
    let positionalAfter = 0
    for (const arg of args) {
        if (arg.startsWith('-') || arg.startsWith('/')) {
            continue
        }
        const next = positionalAfter === 0 ? node.subcommands?.[arg] ?? node.subcommands?.[arg.toLowerCase()] : undefined
        if (next === undefined) {
            positionalAfter++
            continue
        }
        node = typeof next === 'string' ? { description: next } : next
    }
    return { node, positionalAfter }
}
