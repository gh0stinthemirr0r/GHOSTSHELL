import { HighlightRule, RuleColor } from './rules'

/**
 * Output highlighting packs (F-612): curated rule lists for common device and log output,
 * each with sample output and the exact spans it must color (run as unit tests). Packs come
 * after the user's own rules, so user rules win where they overlap. Patterns are written
 * from the output formats themselves.
 */
export interface HighlightPack {
    id: string
    name: string
    description: string
    rules: HighlightRule[]
    /** sample output lines and the [text, color] spans each must produce, in order */
    samples: { line: string, expect: [string, RuleColor][] }[]
}

const rule = (name: string, pattern: string, color: RuleColor, flags = ''): HighlightRule => ({ name, pattern, color, flags, enabled: true })

export const PACKS: HighlightPack[] = [
    {
        id: 'cisco-ios',
        name: 'Cisco IOS',
        description: 'IOS, IOS-XE and NX-OS: interfaces, link states, syslog severities, MAC addresses, CLI errors',
        rules: [
            rule('CLI errors', '^%\\s?(?:Invalid input detected|Incomplete command|Ambiguous command|Unrecognized command)', 'danger'),
            rule('Severity 0-3 messages', '%[A-Z0-9_]+-[0-3]-[A-Z0-9_]+', 'danger'),
            rule('Severity 4 messages', '%[A-Z0-9_]+-4-[A-Z0-9_]+', 'warning'),
            rule('Severity 5-7 messages', '%[A-Z0-9_]+-[5-7]-[A-Z0-9_]+', 'info'),
            rule('Error-disabled', '\\berr-disabled?\\b', 'danger'),
            rule('Shut down', '\\badministratively down\\b|\\bdisabled\\b', 'warning'),
            rule('Down', '\\bdown\\b', 'danger'),
            rule('Not connected', '\\bnotconnect\\b', 'muted'),
            rule('Up', '\\b(?:up|connected)\\b', 'success'),
            rule('Interfaces', '\\b(?:(?:Gigabit|TenGigabit|TwentyFiveGig|FortyGigabit|HundredGig|Fast)?Ethernet|Gi|Te|Tw|Fo|Hu|Fa|Eth|Port-channel|Po|Vlan|Loopback|Lo|Tunnel|Tu|Serial|Se|mgmt)\\d+(?:\\/\\d+)*(?:\\.\\d+)?\\b', 'accent'),
            rule('MAC addresses', '\\b[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4}\\b', 'accent', 'i'),
        ],
        samples: [
            { line: 'GigabitEthernet0/1 is up, line protocol is up (connected)', expect: [['GigabitEthernet0/1', 'accent'], ['up', 'success'], ['up', 'success'], ['connected', 'success']] },
            { line: 'Te1/0/1 is administratively down, line protocol is down (disabled)', expect: [['Te1/0/1', 'accent'], ['administratively down', 'warning'], ['down', 'danger'], ['disabled', 'warning']] },
            { line: 'Gi0/2      notconnect   1    auto   auto 10/100/1000BaseTX', expect: [['Gi0/2', 'accent'], ['notconnect', 'muted']] },
            { line: '*Mar  1 00:01:12.345: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up', expect: [['%LINK-3-UPDOWN', 'danger'], ['GigabitEthernet0/1', 'accent'], ['up', 'success']] },
            { line: '*Mar  1 00:01:13.345: %LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan10, changed state to down', expect: [['%LINEPROTO-5-UPDOWN', 'info'], ['Vlan10', 'accent'], ['down', 'danger']] },
            { line: 'Gi0/3 is down (err-disabled)', expect: [['Gi0/3', 'accent'], ['down', 'danger'], ['err-disabled', 'danger']] },
            // the syslog message itself says "err-disable state", without the d
            { line: '*Mar  1 00:02:41.117: %PM-4-ERR_DISABLE: bpduguard error detected on Gi0/2, putting Gi0/2 in err-disable state', expect: [['%PM-4-ERR_DISABLE', 'warning'], ['Gi0/2', 'accent'], ['Gi0/2', 'accent'], ['err-disable', 'danger']] },
            { line: ' 10    0050.56c0.0001    DYNAMIC     Gi0/1', expect: [['0050.56c0.0001', 'accent'], ['Gi0/1', 'accent']] },
            { line: '% Invalid input detected at \'^\' marker.', expect: [['% Invalid input detected', 'danger']] },
        ],
    },
    {
        id: 'junos',
        name: 'Juniper Junos',
        description: 'Junos interfaces and link states, configuration hierarchy, commit results',
        rules: [
            rule('Errors', '\\berror:', 'danger', 'i'),
            rule('Warnings', '\\bwarning:', 'warning', 'i'),
            rule('Commit complete', '\\bcommit complete\\b', 'success'),
            rule('Hierarchy', '^\\[edit[^\\]]*\\]', 'info'),
            rule('Down', '\\bdown\\b', 'danger', 'i'),
            rule('Up', '\\bup\\b', 'success', 'i'),
            rule('Interfaces', '\\b(?:(?:ge|xe|et|fe|so|gr|ip|lt|vt)-\\d+\\/\\d+\\/\\d+|ae\\d+|lo\\d+|fxp\\d+|em\\d+|me\\d+|reth\\d+|st\\d+|irb|vlan)(?:\\.\\d+)?\\b', 'accent'),
        ],
        samples: [
            { line: 'Interface               Admin Link Proto    Local                 Remote', expect: [] },
            { line: 'ge-0/0/0                up    up', expect: [['ge-0/0/0', 'accent'], ['up', 'success'], ['up', 'success']] },
            { line: 'ge-0/0/0.0              up    up   inet     10.0.0.1/30', expect: [['ge-0/0/0.0', 'accent'], ['up', 'success'], ['up', 'success']] },
            { line: 'xe-0/1/0                up    down', expect: [['xe-0/1/0', 'accent'], ['up', 'success'], ['down', 'danger']] },
            { line: 'ae0                     down  down', expect: [['ae0', 'accent'], ['down', 'danger'], ['down', 'danger']] },
            { line: 'lo0.0                   up    up   inet     192.0.2.1', expect: [['lo0.0', 'accent'], ['up', 'success'], ['up', 'success']] },
            { line: '[edit interfaces]', expect: [['[edit interfaces]', 'info']] },
            { line: 'user@router# commit', expect: [] },
            { line: 'error: configuration check-out failed', expect: [['error:', 'danger']] },
            { line: 'warning: statement has no contents; ignored', expect: [['warning:', 'warning']] },
            { line: 'commit complete', expect: [['commit complete', 'success']] },
        ],
    },
    {
        id: 'linux-logs',
        name: 'Linux logs',
        description: 'syslog and journal lines: timestamps, levels, systemd units, kernel memory errors',
        rules: [
            rule('Timestamps', '^(?:[A-Z][a-z]{2} [ \\d]\\d \\d\\d:\\d\\d:\\d\\d|\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?(?:Z|[+-]\\d\\d:?\\d\\d)?)', 'muted'),
            rule('Failed units', '\\bFailed to start\\b|\\bfailed with result\\b', 'danger'),
            rule('Errors', '\\b(?:emerg|alert|crit(?:ical)?|err(?:or)?|fatal|panic|segfault|out of memory|oom-killer)\\b', 'danger', 'i'),
            rule('Warnings', '\\bwarn(?:ing)?\\b', 'warning', 'i'),
            rule('Notices', '\\b(?:notice|info)\\b', 'info', 'i'),
            rule('Debug', '\\b(?:debug|trace)\\b', 'muted', 'i'),
            rule('Units', '\\b[\\w@.-]+\\.(?:service|socket|timer|mount|target|slice|scope)\\b', 'accent'),
            rule('Started', '\\b(?:Started|Finished|Reached target)\\b', 'success'),
            rule('Process ids', '\\[\\d+\\]', 'muted'),
        ],
        samples: [
            { line: 'Nov  5 18:02:11 lab-box systemd[1]: Started nginx.service - A high performance web server.', expect: [['Nov  5 18:02:11', 'muted'], ['[1]', 'muted'], ['Started', 'success'], ['nginx.service', 'accent']] },
            { line: 'Nov  5 18:02:12 lab-box kernel: Out of memory: Killed process 4242 (java)', expect: [['Nov  5 18:02:12', 'muted'], ['Out of memory', 'danger']] },
            { line: '2026-11-05T18:02:13.120Z lab-box app[311]: ERROR database connection lost', expect: [['2026-11-05T18:02:13.120Z', 'muted'], ['[311]', 'muted'], ['ERROR', 'danger']] },
            { line: '2026-11-05T18:02:14+00:00 lab-box app[311]: WARN retrying in 5s', expect: [['2026-11-05T18:02:14+00:00', 'muted'], ['[311]', 'muted'], ['WARN', 'warning']] },
            { line: 'Nov  5 18:02:15 lab-box systemd[1]: backup.timer: Failed to start Nightly backup.', expect: [['Nov  5 18:02:15', 'muted'], ['[1]', 'muted'], ['backup.timer', 'accent'], ['Failed to start', 'danger']] },
            { line: 'Nov  5 18:02:16 lab-box sshd[901]: INFO Accepted publickey for ops', expect: [['Nov  5 18:02:16', 'muted'], ['[901]', 'muted'], ['INFO', 'info']] },
        ],
    },
    {
        id: 'web-access',
        name: 'Web access logs',
        description: 'Apache and nginx access logs: clients, times, methods, status classes',
        rules: [
            rule('Clients', '^(?:\\d{1,3}\\.){3}\\d{1,3}\\b|^[0-9a-f]*:[0-9a-f:]+', 'accent', 'i'),
            rule('Times', '\\[\\d\\d\\/\\w{3}\\/\\d{4}:\\d\\d:\\d\\d:\\d\\d [+-]\\d{4}\\]', 'muted'),
            rule('Methods', '(?<=")(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\\b', 'info'),
            rule('Server errors', '(?<=" )5\\d\\d\\b', 'danger'),
            rule('Client errors', '(?<=" )4\\d\\d\\b', 'warning'),
            rule('Redirects', '(?<=" )3\\d\\d\\b', 'info'),
            rule('Success', '(?<=" )2\\d\\d\\b', 'success'),
        ],
        samples: [
            { line: '203.0.113.7 - - [05/Nov/2026:18:02:11 +0000] "GET /index.html HTTP/1.1" 200 5120 "-" "curl/8.5.0"', expect: [['203.0.113.7', 'accent'], ['[05/Nov/2026:18:02:11 +0000]', 'muted'], ['GET', 'info'], ['200', 'success']] },
            { line: '198.51.100.23 - alice [05/Nov/2026:18:02:12 +0000] "POST /api/login HTTP/2.0" 401 87 "-" "Mozilla/5.0"', expect: [['198.51.100.23', 'accent'], ['[05/Nov/2026:18:02:12 +0000]', 'muted'], ['POST', 'info'], ['401', 'warning']] },
            { line: '192.0.2.10 - - [05/Nov/2026:18:02:13 +0000] "GET /old HTTP/1.1" 301 0 "-" "curl/8.5.0"', expect: [['192.0.2.10', 'accent'], ['[05/Nov/2026:18:02:13 +0000]', 'muted'], ['GET', 'info'], ['301', 'info']] },
            { line: '2001:db8::5 - - [05/Nov/2026:18:02:14 +0000] "DELETE /report HTTP/1.1" 503 312 "-" "curl/8.5.0"', expect: [['2001:db8::5', 'accent'], ['[05/Nov/2026:18:02:14 +0000]', 'muted'], ['DELETE', 'info'], ['503', 'danger']] },
        ],
    },
    {
        id: 'kubernetes',
        name: 'Kubernetes',
        description: 'kubectl tables: pod and resource states, unready counts',
        rules: [
            rule('Headers', '^(?:NAMESPACE|NAME)\\s+\\S.*', 'muted'),
            rule('Failing', '\\b(?:CrashLoopBackOff|ImagePullBackOff|ErrImagePull|Error|OOMKilled|Evicted|CreateContainerConfigError|InvalidImageName|Failed|Unknown)\\b', 'danger'),
            rule('Changing', '\\b(?:Pending|ContainerCreating|PodInitializing|Init:\\d+\\/\\d+|Terminating|NotReady)\\b', 'warning'),
            rule('Healthy', '\\b(?:Running|Completed|Succeeded|Ready|Bound|Active)\\b', 'success'),
            rule('Not ready', '(?<=\\s)0\\/[1-9]\\d*(?=\\s)', 'warning'),
        ],
        samples: [
            { line: 'NAMESPACE   NAME                         READY   STATUS             RESTARTS      AGE', expect: [['NAMESPACE   NAME                         READY   STATUS             RESTARTS      AGE', 'muted']] },
            { line: 'prod        api-7d9f8b6c5-x2kqp          1/1     Running            0             3d', expect: [['Running', 'success']] },
            { line: 'prod        worker-5c6d7f8b9-abcde       0/1     CrashLoopBackOff   12 (2m ago)   1h', expect: [['0/1', 'warning'], ['CrashLoopBackOff', 'danger']] },
            { line: 'prod        web-6b7c8d9e0-fghij          0/1     ImagePullBackOff   0             5m', expect: [['0/1', 'warning'], ['ImagePullBackOff', 'danger']] },
            { line: 'prod        cache-0                      0/1     Pending            0             30s', expect: [['0/1', 'warning'], ['Pending', 'warning']] },
            { line: 'prod        db-0                         1/1     Terminating        0             20d', expect: [['Terminating', 'warning']] },
            { line: 'node-a      Ready    control-plane   41d   v1.31.2', expect: [['Ready', 'success']] },
        ],
    },
]

/**
 * The pack rules that apply to a terminal: `selection` maps pack ids to "all" or a profile
 * group id; rule names are prefixed with the pack name for the settings and trigger messages.
 */
export function packRules (selection: Record<string, string|undefined>|undefined, group: string|undefined): HighlightRule[] {
    const out: HighlightRule[] = []
    for (const pack of PACKS) {
        const scope = selection?.[pack.id]
        if (scope && (scope === 'all' || scope === group)) {
            out.push(...pack.rules.map(r => ({ ...r, name: `${pack.name}: ${r.name}` })))
        }
    }
    return out
}
