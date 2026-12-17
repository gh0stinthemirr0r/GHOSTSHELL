import { execFile } from 'child_process'
import { Injectable, Injector } from '@angular/core'
import { ConfigService, NewTabParameters, PartialProfile, Profile, ProfileProvider, ProfilesService, BaseTabComponent } from 'ghostshell-core'
import { TerminalTabComponent } from 'ghostshell-local'
import { ContainerOptions, containerCommand, parseContainerList, parsePodList } from './launch'

export interface ContainerProfile extends Profile {
    options: ContainerOptions
}

const CACHE_MS = 15000
const FAILED_CACHE_MS = 60000
/** How long the first listing may hold up the profile list; later listings refresh in the background */
const FIRST_WAIT_MS = 1500

function run (command: string, args: string[], timeoutMs = 4000): Promise<string> {
    return new Promise((resolve, reject) => {
        execFile(command, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => err ? reject(err) : resolve(stdout))
    })
}

interface CacheEntry {
    at: number
    ok: boolean
    profiles: PartialProfile<ContainerProfile>[]
}

/**
 * Container sessions (F-611): running Docker and Podman containers and Kubernetes pods (the
 * current kubectl context), each with a shell and a logs session. Listing only reads; the
 * CLIs use their own credentials and GHOSTSHELL stores nothing.
 */
@Injectable()
export class ContainerProfilesService extends ProfileProvider<ContainerProfile> {
    id = 'container'
    name = 'Containers'
    configDefaults = {
        options: { engine: 'docker', target: '', namespace: '', container: '', action: 'shell', image: '' },
    }

    private cache = new Map<string, CacheEntry>()
    private pending = new Map<string, Promise<void>>()

    constructor (private injector: Injector, private config: ConfigService) {
        super()
    }

    /** Cached listing; stale results are returned while a refresh runs */
    private async cached (key: string, load: () => Promise<PartialProfile<ContainerProfile>[]>): Promise<PartialProfile<ContainerProfile>[]> {
        const hit = this.cache.get(key)
        const fresh = hit && Date.now() - hit.at < (hit.ok ? CACHE_MS : FAILED_CACHE_MS)
        if (!fresh && !this.pending.has(key)) {
            this.pending.set(key, load().then(
                profiles => { this.cache.set(key, { at: Date.now(), ok: true, profiles }) },
                () => { this.cache.set(key, { at: Date.now(), ok: false, profiles: [] }) },
            ).finally(() => this.pending.delete(key)))
        }
        if (hit) {
            return hit.profiles
        }
        await Promise.race([this.pending.get(key), new Promise(resolve => setTimeout(resolve, FIRST_WAIT_MS))])
        return this.cache.get(key)?.profiles ?? []
    }

    private async listEngine (engine: 'docker' | 'podman'): Promise<PartialProfile<ContainerProfile>[]> {
        const profiles: PartialProfile<ContainerProfile>[] = []
        for (const c of parseContainerList(await run(engine, ['ps', '--format', '{{json .}}']))) {
            for (const action of ['shell', 'logs'] as const) {
                profiles.push({
                    id: `container:${engine}:${c.id}:${action}`,
                    type: 'container',
                    name: action === 'shell' ? `${c.name} (${engine})` : `${c.name} (${engine} logs)`,
                    icon: engine === 'docker' ? 'fab fa-docker' : 'fas fa-box',
                    isBuiltin: true,
                    options: { engine, target: c.id, namespace: '', container: '', action, image: c.image },
                })
            }
        }
        return profiles
    }

    private async listKubernetes (): Promise<PartialProfile<ContainerProfile>[]> {
        const profiles: PartialProfile<ContainerProfile>[] = []
        const pods = parsePodList(await run('kubectl', ['get', 'pods', '--all-namespaces', '-o', 'json', '--request-timeout=3s'], 5000))
        for (const pod of pods) {
            for (const container of pod.containers) {
                const label = `${pod.namespace}/${pod.name}${pod.containers.length > 1 ? `:${container}` : ''}`
                for (const action of ['shell', 'logs'] as const) {
                    profiles.push({
                        id: `container:k8s:${pod.namespace}:${pod.name}:${container}:${action}`,
                        type: 'container',
                        name: action === 'shell' ? `${label} (k8s)` : `${label} (k8s logs)`,
                        icon: 'fas fa-dharmachakra',
                        isBuiltin: true,
                        options: { engine: 'kubectl', target: pod.name, namespace: pod.namespace, container, action, image: '' },
                    })
                }
            }
        }
        return profiles
    }

    async getBuiltinProfiles (): Promise<PartialProfile<ContainerProfile>[]> {
        const s = this.config.store.toolbox?.containers ?? {}
        const lists = await Promise.all([
            s.docker !== false ? this.cached('docker', () => this.listEngine('docker')) : [],
            s.podman !== false ? this.cached('podman', () => this.listEngine('podman')) : [],
            s.kubernetes !== false ? this.cached('kubernetes', () => this.listKubernetes()) : [],
        ])
        return lists.flat()
    }

    async getNewTabParameters (profile: ContainerProfile): Promise<NewTabParameters<BaseTabComponent>> {
        const { command, args } = containerCommand(profile.options)
        const local = this.injector.get(ProfilesService).getConfigProxyForProfile({
            type: 'local',
            name: profile.name,
            icon: profile.icon,
            options: { command, args, env: {}, cwd: null },
        } as any)
        return { type: TerminalTabComponent, inputs: { profile: local } } as any
    }

    getDescription (profile: PartialProfile<ContainerProfile>): string {
        const o = profile.options
        if (!o) {
            return ''
        }
        const verb = o.action === 'logs' ? 'logs' : 'exec'
        return o.engine === 'kubectl' ? `kubectl ${verb} · ${o.namespace}` : `${o.engine} ${verb} · ${o.image}`
    }
}
