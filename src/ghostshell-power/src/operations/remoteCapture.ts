import { isIP } from 'net'
import { Subscription } from 'rxjs'
import { describePcap } from './caseEvidence'

export interface CaptureOptions { iface: string, peer: string, port: number, seconds: number, bytes: number }

/** Linux SSH adapter using timeout and tcpdump. Both local retention and the remote process are bounded. */
export async function captureLinux (ssh: any, options: CaptureOptions, signal: AbortSignal): Promise<Buffer> {
    const { iface, peer, port, seconds, bytes } = options
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,31}$/.test(iface) || !isIP(peer) || peer.includes('%') ||
        !Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(seconds) || seconds < 1 || seconds > 120 ||
        !Number.isInteger(bytes) || bytes < 65536 || bytes > 16 * 1024 * 1024) {
        throw new Error('Choose a valid interface, IP, TCP port, 1–120 seconds and 64 KiB–16 MiB')
    }
    const channel = await ssh.activateChannel(await ssh.openSessionChannel())
    const command = `timeout -k 2 ${seconds} tcpdump -U -n -i ${iface} -s 2048 -w - tcp and host ${peer} and port ${port}`
    return new Promise((resolve, reject) => {
        let received = 0, stderr = ''
        const chunks: Buffer[] = []
        const subs = new Subscription()
        const abort = () => finish()
        const finish = () => {
            if (subs.closed) { return }
            subs.unsubscribe()
            clearTimeout(limit)
            signal.removeEventListener('abort', abort)
            channel.close().catch(() => null)
            const raw = Buffer.concat(chunks)
            if (raw.length < 24) { reject(new Error(stderr || 'No complete PCAP header received')); return }
            // The byte or time budget can cut a packet in flight. Keep only complete packets.
            const magic = raw.subarray(0, 4).toString('hex')
            const le = magic === 'd4c3b2a1' || magic === '4d3cb2a1'
            let end = 24
            while (end + 16 <= raw.length) {
                const length = le ? raw.readUInt32LE(end + 8) : raw.readUInt32BE(end + 8)
                if (length > raw.length - end - 16) { break }
                end += 16 + length
            }
            const data = raw.subarray(0, end)
            try { describePcap(data); resolve(data) } catch (error) { reject(error) }
        }
        const limit = setTimeout(finish, (seconds + 4) * 1000)
        if (signal.aborted) { finish(); return }
        signal.addEventListener('abort', abort, { once: true })
        subs.add(channel.data$.subscribe((chunk: Uint8Array) => {
            const kept = Buffer.from(chunk.subarray(0, bytes - received))
            chunks.push(kept)
            received += kept.length
            if (received === bytes) { finish() }
        }))
        subs.add(channel.extendedData$.subscribe((e: [number, Uint8Array]) => { stderr = (stderr + Buffer.from(e[1]).toString()).slice(-2000) }))
        subs.add(channel.closed$.subscribe(finish))
        channel.requestExec(command).catch((err: Error) => { stderr = String(err); finish() })
    })
}
