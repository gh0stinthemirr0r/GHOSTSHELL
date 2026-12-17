import type { DecryptedLog } from './logSealer'
import { stripAnsi } from './logFormat'

export interface ReplayFrame { elapsed: number, text: string }

/** Allowlist structural output for the ordinary review surface. Arbitrary CLI output can
 * contain unlabeled secrets; exposing its exact text requires an explicit reveal. */
export function reviewFrames (log: DecryptedLog, reveal: boolean): ReplayFrame[] {
    if (!log.frames) { throw new Error('This older recording has no authenticated timing information') }
    if (log.format === 'evidence') { throw new Error('Select a terminal recording') }
    let offset = 0
    const decoder = new TextDecoder()
    return log.frames.map((frame, index) => {
        const bytes = log.data.subarray(offset, offset + frame.bytes)
        offset += frame.bytes
        const text = reveal ? stripAnsi(decoder.decode(bytes, { stream: index < log.frames!.length - 1 }))
            .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '') : '[output masked · ' + frame.bytes + ' bytes]\n'
        return { elapsed: frame.elapsed, text }
    })
}

/** Display only through a text sink. Stop/restart drops the scheduled callback. */
export class TimedReplay {
    private timer: ReturnType<typeof setTimeout>|null = null
    private generation = 0

    stop (): void {
        this.generation++
        if (this.timer !== null) { clearTimeout(this.timer); this.timer = null }
    }

    play (frames: ReplayFrame[], speed: number, show: (text: string) => void, finish: () => void): void {
        if (![1, 2, 4, 8].includes(speed)) { throw new Error('Invalid replay speed') }
        this.stop()
        const generation = this.generation
        const start = performance.now()
        let index = 0
        const advance = () => {
            if (generation !== this.generation) { return }
            const elapsed = (performance.now() - start) * speed
            while (index < frames.length && frames[index].elapsed <= elapsed) { show(frames[index++].text) }
            if (index === frames.length) { this.timer = null; finish(); return }
            this.timer = setTimeout(advance, Math.min(2147483647, Math.max(1, (frames[index].elapsed - elapsed) / speed)))
        }
        advance()
    }
}
