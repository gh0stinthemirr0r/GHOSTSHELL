import * as fs from 'fs/promises'
import * as fsSync from 'fs'
import * as os from 'os'
import { forwardEndpoints, jumpChain } from './sshImportReview'
import * as path from 'path'
import * as glob from 'glob'
import * as yaml from 'js-yaml'
import { Injectable } from '@angular/core'
import { PartialProfile } from 'ghostshell-core'
import {
    SSHProfileImporter,
    PortForwardType,
    SSHProfile,
    AutoPrivateKeyLocator,
} from 'ghostshell-ssh'

import { ElectronService } from './services/electron.service'
import SSHConfig, { LineType } from 'ssh-config'

// Enum to delineate the properties in SSHProfile options
enum SSHProfilePropertyNames {
    IdentitiesOnly = 'identitiesOnly',
    Host = 'host',
    Port = 'port',
    User = 'user',
    X11 = 'x11',
    PrivateKeys = 'privateKeys',
    KeepaliveInterval = 'keepaliveInterval',
    KeepaliveCountMax = 'keepaliveCountMax',
    ReadyTimeout = 'readyTimeout',
    JumpHost = 'jumpHost',
    AgentForward = 'agentForward',
    ProxyCommand = 'proxyCommand',
    ForwardedPorts = 'forwardedPorts',
}

// Data structure to map the (lowercase) ssh-config attributes (as keys) to a tuple
// containing the name of the corresponding SSHProfile attribute
const decodeFields: Record<string, SSHProfilePropertyNames> = {
    identitiesonly: SSHProfilePropertyNames.IdentitiesOnly,
    hostname: SSHProfilePropertyNames.Host,
    user: SSHProfilePropertyNames.User,
    port: SSHProfilePropertyNames.Port,
    forwardx11: SSHProfilePropertyNames.X11,
    serveraliveinterval: SSHProfilePropertyNames.KeepaliveInterval,
    serveralivecountmax: SSHProfilePropertyNames.KeepaliveCountMax,
    connecttimeout: SSHProfilePropertyNames.ReadyTimeout,
    proxyjump: SSHProfilePropertyNames.JumpHost,
    forwardagent: SSHProfilePropertyNames.AgentForward,
    identityfile: SSHProfilePropertyNames.PrivateKeys,
    proxycommand: SSHProfilePropertyNames.ProxyCommand,
    localforward: SSHProfilePropertyNames.ForwardedPorts,
    remoteforward: SSHProfilePropertyNames.ForwardedPorts,
    dynamicforward: SSHProfilePropertyNames.ForwardedPorts,
}

// Function to use the above to return details corresponding to the supplied SSHProperty name.
// If the name of the supplied SSH Config file Property is valid, and one that we process,
// then we get back the name of the corresponding Property in the SSHProfile object
function decodeTarget (SSHProperty: string): string {
    const lower = SSHProperty.toLowerCase()
    if (lower in decodeFields) {
        return decodeFields[lower]
    }
    return ''
}

// Function to combine SSHConfig values into a single string. This is used to smash
// together the proxyCommand values which are split on whitespace and presented as
// an array of objects in the SSHConfig object
function convertSSHConfigValuesToString (arg: string | string[] | object[]): string {
    if (typeof arg === 'string') { return arg }
    let allStrings = true
    for (const item of arg) {
        if (typeof item !== 'string') {
            allStrings = false
            break
        }
    }
    if (allStrings) {
        return arg.join(' ')
    }

    // Have to explicitly unwrap the arg into a list of objects to avoid Typescript grumbles
    const objList: object[] = []
    for (const item of arg) {
        if ( typeof item === 'object' && 'val' in item ) {
            objList.push(item)
        }
    }
    return objList.filter(obj => 'val' in obj)
        .map(obj => 'val' in obj ? obj.val as string: '')
        .join(' ')
}

const SSH_ROOT = path.join(os.homedir(), '.ssh')

/** Only ordinary files below the user's SSH directory are expanded. Match
 * conditions are never handed to ssh-config, including command predicates. */
async function parseSSHConfigFile () {
    const review: string[] = []
    const lines: string[] = []
    const root = await fs.realpath(SSH_ROOT)
    const visited = new Set<string>()
    let match = false
    let total = 0
    async function read (file: string, depth = 0) {
        const real = await fs.realpath(file)
        const stat = await fs.stat(real)
        if (depth > 8 || visited.size >= 128 || visited.has(real) || !stat.isFile() ||
            path.relative(root, real).startsWith('..') || path.isAbsolute(path.relative(root, real)) ||
            (total += stat.size) > 2 * 1024 * 1024) {
            throw new Error('Unsafe or excessive SSH include')
        }
        visited.add(real)
        const raw = await fs.readFile(real, 'utf8')
        for (const [index, line] of raw.split(/\r?\n/).entries()) {
            const item = /^\s*([A-Za-z][A-Za-z0-9]*)[\s=]+(.*)$/.exec(line)
            if (!item) { continue }
            const key = item[1].toLowerCase()
            const location = path.relative(root, real) + ':' + (index + 1) + ' · ' + item[1]
            if (key === 'host') { match = false }
            if (key === 'match') {
                review.push(location + ' condition and block omitted')
                match = true
            }
            if (match) { continue }
            if (key === 'include') {
                const value = item[2].trim().replace(/^"(.*)"$/, '$1')
                const relative = value.replace(/^~\/\.ssh\//, '')
                if (depth > 7 || lines.some(l => /^\s*host[\s=]/i.test(l)) || !/^[\w./?*-]+$/.test(relative) ||
                    relative.includes('..') || relative.includes('**') || path.isAbsolute(relative)) {
                    review.push(location + ' conditional or unsupported include omitted')
                    continue
                }
                const files = glob.sync(relative, { cwd: SSH_ROOT, nodir: true }).sort()
                if (!files.length) { review.push(location + ' matched no files') }
                for (const name of files.slice(0, 128)) {
                    try { await read(path.join(SSH_ROOT, name), depth + 1) } catch { review.push(location + ' unsafe or unreadable include omitted') }
                }
                if (files.length > 128) { review.push(location + ' include limit reached') }
                continue
            }
            if (key !== 'host' && !decodeTarget(key)) {
                const isAlgorithm = /^(kexalgorithms|ciphers|macs|hostkeyalgorithms|pubkeyacceptedalgorithms|casignaturealgorithms)$/.test(key)
                const names = item[2].split('#')[0].trim()
                const detail = isAlgorithm && /^[a-zA-Z0-9,.*+@^_-]{1,320}$/.test(names) ? ' · ' + names : ''
                const impact = /^(stricthostkeychecking|userknownhostsfile|globalknownhostsfile|hostkeyalias|verifyhostkeydns|revokedhostkeys|checkhostip)$/.test(key)
                    ? ' · verify the app pin or CA separately' : ''
                review.push(location + ' omitted' + detail + impact)
            }
            else {
                if (key === 'proxycommand') { review.push(location + ' external program requires independent review') }
                lines.push(line)
            }
        }
    }
    await read(path.join(SSH_ROOT, 'config'))
    return { config: SSHConfig.parse(lines.join('\n') + '\n'), review }
}

// Function to convert an SSH Profile name into a sha256 hash-based ID
async function hashSSHProfileName (name: string) {
    const textEncoder = new TextEncoder()
    const encoded = textEncoder.encode(name)
    const hash = await crypto.subtle.digest('SHA-256', encoded)
    const hashArray = Array.from(new Uint8Array(hash))
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('')
}

// Function to take an ssh-config entry and convert it into an SSHProfile
async function convertHostToSSHProfile (host: string, settings: Record<string, string | string[] | object[] >): Promise<PartialProfile<SSHProfile>> {

    // inline function to generate an id for this profile
    const deriveID = async (name: string) => 'openssh-config:' + await hashSSHProfileName(name)

    // Start point of the profile, with an ID, name, type and group
    const thisProfile: PartialProfile<SSHProfile> = {
        id: await deriveID(host),
        name: `${host} (.ssh/config)`,
        type: 'ssh',
        group: 'Imported from .ssh/config',
    }
    const options: Partial<SSHProfile['options']> = {}
    const review: string[] = []

    // for each ssh-config key in turn...
    for (const key in settings) {
        // decode a target attribute and an action
        const targetName = decodeTarget(key)

        switch (targetName) {

            // The following have single string values
            case SSHProfilePropertyNames.User:
            case SSHProfilePropertyNames.Host:
            case SSHProfilePropertyNames.JumpHost:
                const basicString = settings[key]
                if (typeof basicString === 'string') {
                    if (targetName === SSHProfilePropertyNames.JumpHost) {
                        options[targetName] = await deriveID(basicString)
                    } else {
                        options[targetName] = basicString
                    }
                } else {
                    console.log('Unexpected value in settings for ' + key)
                }
                break

            // The following have single integer values
            case SSHProfilePropertyNames.Port:
            case SSHProfilePropertyNames.KeepaliveCountMax:
                const numberString = settings[key]
                if (typeof numberString === 'string') {
                    options[targetName] = parseInt(numberString, 10)
                } else {
                    console.log('Unexpected value in settings for ' + key)
                }
                break

            // KeepaliveInterval and ReadyTimeout are in seconds in SSH config but milliseconds in GhostShell
            case SSHProfilePropertyNames.KeepaliveInterval:
            case SSHProfilePropertyNames.ReadyTimeout:
                const secondsString = settings[key]
                if (typeof secondsString === 'string') {
                    const parsedSeconds = parseInt(secondsString, 10)
                    if (!isNaN(parsedSeconds) && parsedSeconds >= 0) {
                        options[targetName] = parsedSeconds * 1000
                    } else {
                        console.log(`Invalid value for ${key}: "${secondsString}"`)
                    }
                } else {
                    console.log('Unexpected value in settings for ' + key)
                }
                break

            // The following have single yes/no values
            case SSHProfilePropertyNames.IdentitiesOnly:
            case SSHProfilePropertyNames.X11:
            case SSHProfilePropertyNames.AgentForward:
                let booleanString = settings[key]
                booleanString = typeof booleanString === 'string' ? booleanString.toLowerCase() : ''
                if ( booleanString === 'yes' || booleanString === 'no' ) {
                    options[targetName] = booleanString === 'yes'
                } else {
                    console.log('Unexpected value in settings for ' + key)
                }
                break

            // ProxyCommand will be an array if unquoted and containing multiple words,
            // or a simple string otherwise
            case SSHProfilePropertyNames.ProxyCommand:
                const proxyCommand = convertSSHConfigValuesToString(settings[key])
                if (proxyCommand.toLowerCase() !== 'none') { options[targetName] = proxyCommand }
                break

            // IdentityFile may have multiple values and the need to have '~' converted to the
            // path to the HOME directory
            case SSHProfilePropertyNames.PrivateKeys:
                const processedKeys: string [] = (settings[key] as string[]).map( s => {
                    let retVal: string = s
                    if (s.startsWith('~/')) {
                        retVal = path.join(os.homedir(), s.slice(2))
                    }
                    return retVal
                })
                options[targetName] = processedKeys.filter(key => key.toLowerCase() !== 'none')
                if (!options.privateKeys?.length) { options.identitiesOnly = true }
                break

            // The port forwarding directives all end up in the same space, but with a different value
            // in the SSHProfileOptions object
            case SSHProfilePropertyNames.ForwardedPorts:
                const forwardTypeString = key.toLowerCase()
                let forwardType: PortForwardType | null = null
                switch (forwardTypeString) {
                    case 'localforward':
                        forwardType = PortForwardType.Local
                        break
                    case 'remoteforward':
                        forwardType = PortForwardType.Remote
                        break
                    case 'dynamicforward':
                        forwardType = PortForwardType.Dynamic
                        break
                }
                if (forwardType) {
                    options[targetName] ??= []
                    for (const forwarderDetails of settings[key]) {
                        if (typeof forwarderDetails === 'string') {
                            try {
                                options.forwardedPorts!.push({ ...forwardEndpoints(forwarderDetails, forwardType === PortForwardType.Dynamic), type: forwardType, description: forwarderDetails })
                            } catch { review.push('Unsupported ' + key + ' omitted') }
                        }
                    }
                }
                break

        }

    }
    options.importReview = review
    thisProfile.options = options
    return thisProfile
}

async function convertToSSHProfiles (config: SSHConfig, review: string[]): Promise<PartialProfile<SSHProfile>[]> {
    const myMap = new Map<string, PartialProfile<SSHProfile>>()

    function noWildCardsInName (name: string) {
        return !/[?!*]/.test(name)
    }

    for (const entry of config) {
        // Each entry represents a line in the SSH Config. If the line is a 'Host' line,
        // then it will also contain the configuration for that identifiable Host.
        // There may be more than one host per line and some 'Hosts' have wildcards in their
        // names
        // If this is a genuine entry rather than a Comment...
        // ... and there is a 'Host' Parameter
        if (entry.type === LineType.DIRECTIVE && entry.param.toLowerCase() === 'host') {

            // for each Name in this entry
            const hostList: string[] = []
            // if there is more than one host specified on this line, then the names will be
            // in an array
            if (typeof entry.value === 'string') {
                hostList.push(entry.value)
            } else if (Array.isArray(entry.value)) {
                for (const item of entry.value) {
                    hostList.push(item.val)
                }
            }
            // for each Host identified on this line, check that there are no wildcards in the
            // name and that we've not seen the name before.
            // If that is the case, then get the full configuration for this name and convert it
            // into an SSHProfile. OpenSSH defaults HostName to the Host alias when it is omitted.
            for (const host of hostList) {
                if (noWildCardsInName(host)) {
                    if (!myMap.has(host)) {
                        // NOTE: SSHConfig.compute() lies about the return types
                        const configuration: Record<string, string | string[] | object[]> = config.compute(host)
                        const hasHostName = Object.keys(configuration).some(key => key.toLowerCase() === 'hostname')
                        if (!hasHostName) {
                            configuration.HostName = host
                        }
                        const profile = await convertHostToSSHProfile(host, configuration)
                        const opts = profile.options!
                        const warnings = opts.importReview!
                        const route = Object.entries(configuration).find(([key]) => key.toLowerCase() === 'proxyjump')?.[1]
                        if (typeof route === 'string' && route.toLowerCase() === 'none') { opts.jumpHost = null }
                        else if (typeof route === 'string') {
                            try {
                                let previous: string|null = null
                                const names: string[] = []
                                const generated: PartialProfile<SSHProfile>[] = []
                                for (const hop of jumpChain(route)) {
                                    const before = await convertHostToSSHProfile(hop.host, config.compute(hop.host))
                                    const p = before.options!
                                    if (p.proxyCommand || p.jumpHost) { throw new Error('Nested proxy') }
                                    p.host ||= hop.host
                                    p.port = hop.port ?? p.port
                                    p.user = hop.user ?? p.user
                                    p.jumpHost = previous
                                    names.push((p.user ? p.user + '@' : '') + p.host + ':' + (p.port ?? 22))
                                    before.id = 'openssh-jump:' + await hashSSHProfileName(JSON.stringify([host, names]))
                                    before.name = hop.host + ' → ' + host + ' (hop ' + names.length + ')'
                                    p.importReview = [...review, ...p.importReview!]
                                    previous = before.id
                                    generated.push(before)
                                }
                                for (const hop of generated) { myMap.set(hop.id!, hop) }
                                opts.jumpHost = previous
                                warnings.push('Route · ' + [...names, opts.host].join(' → '))
                            } catch {
                                // Leave the unresolved id intact to block an accidental direct connection.
                                opts.jumpHost = 'unsupported-jump:' + await hashSSHProfileName(host)
                                warnings.push('Unsupported ProxyJump. Configure this route manually.')
                            }
                        }
                        if (opts.forwardedPorts?.length) {
                            warnings.push(...opts.forwardedPorts.map(f => f.type + ' · ' + f.description))
                        }
                        if (opts.identitiesOnly) { warnings.push('Use only selected identities') }
                        if (opts.host !== host) { warnings.push(host + ' → ' + opts.host) }
                        warnings.push(...review.slice(0, 40))
                        if (review.length > 40) { warnings.push('Additional unsupported directives. Review the full file.') }
                        opts.importReview = warnings
                        myMap.set(host, profile)
                    }
                }
            }
        }
    }
    // Convert the values from the map into a list of Partial SSHProfiles sorted
    // by Hostname
    return [...myMap.values()].sort((a, b) => a.name.localeCompare(b.name))
}

@Injectable({ providedIn: 'root' })
export class OpenSSHImporter extends SSHProfileImporter {
    private pending: Promise<PartialProfile<SSHProfile>[]> | null = null

    async getProfiles (): Promise<PartialProfile<SSHProfile>[]> {
        this.pending ??= parseSSHConfigFile().then(({ config, review }) => convertToSSHProfiles(config, review))
            .catch(e => {
                if (e.code === 'ENOENT') { return [] }
                throw new Error('Could not read OpenSSH configuration')
            })
            .finally(() => { this.pending = null })
        return this.pending
    }
}

@Injectable({ providedIn: 'root' })
export class StaticFileImporter extends SSHProfileImporter {
    private configPath: string

    constructor (
        electron: ElectronService,
    ) {
        super()
        this.configPath = path.join(electron.app.getPath('userData'), 'ssh-profiles.yaml')
    }

    async getProfiles (): Promise<PartialProfile<SSHProfile>[]> {
        const deriveID = async name => 'file-config:' + await hashSSHProfileName(name)

        if (!fsSync.existsSync(this.configPath)) {
            return []
        }

        const content = await fs.readFile(this.configPath, 'utf8')
        if (!content) {
            return []
        }

        return Promise.all((yaml.load(content) as PartialProfile<SSHProfile>[]).map(async item => ({
            ...item,
            id: await deriveID(item.name),
            type: 'ssh',
        })))
    }
}


@Injectable({ providedIn: 'root' })
export class PrivateKeyLocator extends AutoPrivateKeyLocator {
    async getKeys (): Promise<[string, Buffer][]> {
        const results: [string, Buffer][] = []
        const keysPath = path.join(process.env.HOME!, '.ssh')
        if (!fsSync.existsSync(keysPath)) {
            return results
        }
        for (const file of await fs.readdir(keysPath)) {
            if (/^id_[\w\d]+$/.test(file)) {
                const privateKeyContents = await fs.readFile(
                    path.join(keysPath, file),
                    { encoding: null },
                )
                results.push([file, privateKeyContents])
            }
        }
        return results
    }
}
