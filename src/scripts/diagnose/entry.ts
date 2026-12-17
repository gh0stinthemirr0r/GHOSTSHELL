import { explainPath, investigate, pathMatrix, validateDestination } from '../../ghostshell-power/src/operations/pathInvestigation'
import type { PathObservation, PathOptions } from '../../ghostshell-power/src/operations/pathInvestigation'
import { comparePaths, offlineReport } from '../../ghostshell-power/src/operations/fieldChecks'
import * as fs from 'node:fs/promises'

async function readRun (filename: string, label: string) {
    const stat = await fs.stat(filename)
    if (!stat.isFile() || stat.size > 4 * 1024 * 1024) { throw new Error('Diagnostic report exceeds the file limit') }
    const text = await fs.readFile(filename, 'utf8')
    const doc = JSON.parse(text)
    if (doc?.version !== 1) { throw new Error('Invalid diagnostic report') }
    const rows = offlineReport(text, { portable: true })
    for (const row of rows) { row.vantage = label + ' · ' + row.vantage.slice('Imported · '.length) }
    return { host: doc.target.host, port: doc.target.port, rows }
}

function printMatrix (rows: PathObservation[]) {
    for (const item of pathMatrix(rows)) {
        console.log([item.time, item.vantage, 'Round ' + (item.round ?? 'unknown'), item.family, item.peer,
            'DNS ' + item.dns, 'Route ' + item.route, 'TCP ' + item.tcp, 'TLS ' + item.tls, item.sni,
            item.elapsedMs !== undefined && item.elapsedMs + ' ms', item.correlation].filter(Boolean).join('  '))
    }
}

function options (flags: string[]): PathOptions {
    const result: PathOptions = {}
    for (const flag of flags) {
        if (flag === '--tls' || flag === '--json') { continue }
        if (/^--repeat=[123]$/.test(flag) && !result.repeat) { result.repeat = Number(flag.slice(9)) }
        else if (/^--peers=(auto|all|ipv4|ipv6)$/.test(flag) && !result.peers) { result.peers = flag.slice(8) as PathOptions['peers'] }
        else { throw new Error('Unknown or duplicate option. Use --help for permitted values.') }
    }
    return result
}

async function main (): Promise<void> {
    const args = process.argv.slice(2)
    if (!args.length || args.includes('--help')) {
        console.log('Usage: node ghostshell-diagnose.cjs HOST PORT [--tls] [--json] [--peers=auto|all|ipv4|ipv6] [--repeat=1|2|3]\n       node ghostshell-diagnose.cjs --compare first.json second.json\nChecks one service from this workstation. The default is a single OS-selected peer. Other modes test up to four resolved addresses per round. Rounds are separated by two seconds. Add --tls to check the requested name. Compare saved JSON files offline.')
        return
    }
    if (args[0] === '--compare') {
        if (args.length !== 3) { throw new Error('Supply two saved JSON report files') }
        const [first, second] = await Promise.all([readRun(args[1], 'First vantage'), readRun(args[2], 'Second vantage')])
        if (first.host.toLowerCase() !== second.host.toLowerCase() || first.port !== second.port) { throw new Error('Select reports for the same target and port') }
        const rows = [...first.rows, ...second.rows]
        console.log(`Comparison for ${first.host}:${first.port}`)
        console.log(comparePaths(rows))
        printMatrix(rows)
        for (const line of explainPath(rows, first.host)) { console.log(line) }
        return
    }
    const [host, rawPort, ...flags] = args
    const port = Number(rawPort)
    validateDestination(host, port)
    const observations = await investigate(host, port, flags.includes('--tls'), null, '', options(flags))
    const interpretation = explainPath(observations, host)
    if (flags.includes('--json')) {
        console.log(JSON.stringify({ version: 1, target: { host, port }, platform: process.platform, observations, interpretation }, null, 2))
    } else {
        console.log(`${host}:${port} from this ${process.platform} workstation`)
        printMatrix(observations)
        for (const note of interpretation) { console.log(note) }
        for (const row of observations) {
            const socket = row.peer ? '\n' + (row.source || 'Unknown source') + ' → ' + row.peer : ''
            console.log(`\n${row.test} · ${row.time}${socket}\n${row.output}`)
        }
    }
    if (!observations.some(row => row.test === 'TCP') || observations.some(row => row.status === 'unresolved')) { process.exitCode = 2 }
}
main().catch(error => { console.error(error.message); process.exitCode = 1 })
