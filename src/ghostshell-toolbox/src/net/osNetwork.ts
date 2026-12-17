import { isIP } from 'net'
import type { Connection } from './netUtils'

export interface SystemCommand { name: string, args: string[] }

export function probeCommand (platform: NodeJS.Platform, kind: 'ping'|'trace', address: string, count?: number, waitSeconds = 1): SystemCommand {
    const v6 = isIP(address) === 6
    if (!isIP(address) || !/^[A-Za-z0-9:.%_-]+$/.test(address)) { throw new Error('Invalid probe address') }
    if (platform === 'win32') {
        return kind === 'ping' ? {name:'ping', args:[v6 ? '-6' : '-4', ...(count ? ['-n', String(count)] : ['-t']), '-w',String(waitSeconds * 1000),address]} :
            {name:'tracert', args:[v6 ? '-6' : '-4','-d','-w','1000','-h','30',address]}
    }
    const linux = platform === 'linux'
    const bsd = ['darwin','freebsd','openbsd'].includes(platform)
    if (!linux && !bsd) { throw new Error('System ping and traceroute are unavailable on ' + platform) }
    if (kind === 'trace') {
        return {name: bsd && v6 ? 'traceroute6' : 'traceroute', args:[...(linux && v6 ? ['-6'] : []),'-n','-w','1','-q','3','-m','30',address]}
    }
    const flags = linux ? ['-W',String(waitSeconds),'-O'] : platform === 'openbsd' ? ['-w',String(waitSeconds)] : platform === 'darwin' && v6 ? [] : ['-W',String(waitSeconds*1000)]
    const name = v6 && (platform === 'darwin' || platform === 'openbsd') ? 'ping6' : 'ping'
    return {name,args:[...(count ? ['-c',String(count)] : []),'-n','-i','1',...flags,address]}
}

export function socketInventory (platform: NodeJS.Platform): SystemCommand[] {
    if (platform === 'win32') { return [{name:'netstat',args:['-ano']}] }
    if (platform === 'linux') { return [{name:'ss',args:['-H','-a','-n','-t','-u','-p']}] }
    if (['darwin','freebsd','openbsd'].includes(platform)) {
        return ['inet','inet6'].map(family => ({name:'netstat',args:['-an','-f',family]}))
    }
    throw new Error('Connection inventory unavailable on ' + platform)
}

export function parseUnixSockets (platform: NodeJS.Platform, output: string): (Connection & { process: string })[] {
    const rows: (Connection & { process: string })[] = []
    for (const line of output.split(/\r?\n/)) {
        const cols = line.trim().split(/\s+/)
        const proto = /^(tcp|udp)(?:4|6|46)?$/.exec(cols[0])
        if (!proto) { continue }
        const protocol = proto[1] === 'tcp' ? 'TCP' : 'UDP'
        if (platform === 'linux') {
            if (cols.length < 6 || !/^\d+$/.test(cols[2]) || !/^\d+$/.test(cols[3])) { continue }
            const owner = /\("([^"]+)",pid=(\d+)/.exec(line)
            rows.push({ protocol, local:cols[4], remote:cols[5], state:cols[1], pid:owner ? Number(owner[2]) : null, process:owner?.[1] || '' })
        } else if (cols.length >= 5 && /^\d+$/.test(cols[1]) && /^\d+$/.test(cols[2])) {
            rows.push({ protocol, local:cols[3],remote:cols[4],state:protocol === 'TCP' ? cols[5] || '' : '',pid:null,process:'' })
        }
    }
    return rows
}
