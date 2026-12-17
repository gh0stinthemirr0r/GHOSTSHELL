import { NgZone } from '@angular/core'
import { ConfigService } from 'ghostshell-core'
import { HostInfoService, PingMonitor } from './hostInfo.service'
import { QualityBucket, aggregate, aggregateQuality, formatDuration, niceScale, outages, pingStats, quality, qualityGraph, summarize } from './hostStats'

function escapeHtml (text: string): string {
    return text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', '\'': '&#39;' })[c]!)
}

/** A sparkline of the last `count` samples; lost probes are marked in the danger color */
export function sparklineSvg (monitor: PingMonitor, width = 56, height = 14, count = 60): string {
    const samples = monitor.samples.slice(-count)
    if (!samples.length) {
        return ''
    }
    const max = Math.max(20, ...samples.map(s => s.rtt ?? 0))
    const step = width / Math.max(1, count - 1)
    const points = samples.map((s, i) => `${(i * step).toFixed(1)},${s.rtt === null ? height : (height - 1 - s.rtt / max * (height - 2)).toFixed(1)}`)
    const losses = samples.map((s, i) => s.rtt === null ? `<line x1="${(i * step).toFixed(1)}" x2="${(i * step).toFixed(1)}" y1="0" y2="${height}"/>` : '').join('')
    return `<svg class="gs-host-spark" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none"><polyline points="${points.join(' ')}"/><g class="lost">${losses}</g></svg>`
}

/** The connection-quality graph of a run of buckets (see `qualityGraph`) */
export function qualityGraphSvg (buckets: QualityBucket[], width: number, height: number, className = 'gs-qgraph'): string {
    const g = qualityGraph(buckets, width, height)
    return `<svg class="${className}" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" aria-hidden="true">`
        + `<rect class="bg" width="${width}" height="${height}"/>`
        + (['good', 'warn', 'bad'] as const).map(q => g[q] ? `<path class="${q}" d="${g[q]}"/>` : '').join('')
        + '</svg>'
}

const ms = (v: number|null, digits = 1) => v === null ? '—' : `${v.toFixed(digits)} ms`

/** The bar shows three minutes in two-second slices: 90 bars, two pixels each */
const BAR_SECONDS = 180
const BAR_STEP = 2

/**
 * The host status bar along the bottom of the window: hostname, primary IPv4 and one graph of
 * connection quality over time, aggregated over every ping target. Clicking it (or Enter/Space
 * on it) opens a details popup above it; a second click, Escape or a click elsewhere closes it.
 */
export class HostBar {
    private element: HTMLElement|null = null
    private popup: HTMLElement|null = null
    private popupBody: HTMLElement|null = null
    private scheduled = false
    private lastRender = 0

    constructor (
        private host: HostInfoService,
        private config: ConfigService,
        private zone: NgZone,
        private open: () => void,
    ) {
        config.ready$.toPromise().then(() => {
            this.sync()
            config.changed$.subscribe(() => this.sync())
        })
        host.changed$.subscribe(() => this.schedule())
        this.zone.runOutsideAngular(() => {
            document.addEventListener('mousedown', e => {
                const target = e.target as Node
                if (this.popup && !this.popup.contains(target) && !this.element?.contains(target)) {
                    this.closePopup()
                }
            }, true)
            document.addEventListener('keydown', e => {
                if (this.popup && e.key === 'Escape') {
                    e.stopPropagation()
                    this.closePopup()
                }
            }, true)
        })
    }

    private get wanted (): boolean {
        const s = this.config.store.toolbox?.host ?? {}
        return s.enabled !== false && s.statusBar !== false
    }

    private sync (): void {
        if (!this.wanted) {
            this.closePopup()
            this.element?.remove()
            this.element = null
            document.body.classList.remove('gs-host-bar-on')
            return
        }
        if (!this.element) {
            const root = document.querySelector('app-root')
            if (!root) {
                setTimeout(() => this.sync(), 500)
                return
            }
            this.element = document.createElement('div')
            this.element.className = 'gs-host-bar'
            this.element.title = 'Host and network: click for details'
            this.element.tabIndex = 0
            this.element.setAttribute('role', 'button')
            this.element.setAttribute('aria-haspopup', 'dialog')
            // on press, not click: the bar redraws every second, which can swallow a click
            this.element.addEventListener('mousedown', e => {
                if (e.button === 0) {
                    e.preventDefault()
                    this.togglePopup()
                }
            })
            this.element.addEventListener('keydown', e => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    this.togglePopup()
                }
            })
            root.appendChild(this.element)
            document.body.classList.add('gs-host-bar-on')
        }
        this.schedule()
    }

    togglePopup (): void {
        if (this.popup) {
            this.closePopup()
        } else {
            this.openPopup()
        }
    }

    private openPopup (): void {
        if (!this.element) {
            return
        }
        this.popup = document.createElement('div')
        this.popup.className = 'gs-host-popup'
        this.popup.setAttribute('role', 'dialog')
        this.popup.setAttribute('aria-label', 'Host and network details')
        this.popup.innerHTML = `
            <div class="gs-host-popup-head">
                <span class="gs-host-popup-title"></span>
                <span class="gs-host-popup-actions">
                    <button type="button" data-action="refresh" title="Read the adapters and DNS settings again">Refresh</button>
                    <button type="button" data-action="reset" title="Clear the ping history">Reset</button>
                    <button type="button" data-action="open" title="The same details on a page in Network tools">Open as page</button>
                    <button type="button" data-action="close" aria-label="Close">×</button>
                </span>
            </div>
            <div class="gs-host-popup-body"></div>`
        this.popupBody = this.popup.querySelector('.gs-host-popup-body')
        this.popup.addEventListener('click', e => {
            const action = (e.target as HTMLElement).closest('[data-action]')?.getAttribute('data-action')
            if (action === 'close') {
                this.closePopup()
            } else if (action === 'refresh') {
                this.host.refresh()
            } else if (action === 'reset') {
                this.host.resetMonitors()
            } else if (action === 'open') {
                this.closePopup()
                this.zone.run(() => this.open())
            }
        })
        document.body.appendChild(this.popup)
        this.element.classList.add('open')
        this.element.setAttribute('aria-expanded', 'true')
        this.renderPopup()
    }

    private closePopup (): void {
        this.popup?.remove()
        this.popup = null
        this.popupBody = null
        this.element?.classList.remove('open')
        this.element?.setAttribute('aria-expanded', 'false')
    }

    private schedule (): void {
        if (this.scheduled || !this.element) {
            return
        }
        this.scheduled = true
        this.zone.runOutsideAngular(() => setTimeout(() => {
            this.scheduled = false
            this.render()
            this.renderPopup()
        }, Math.max(0, 1000 - (Date.now() - this.lastRender))))
    }

    private render (): void {
        if (!this.element) {
            return
        }
        const now = this.lastRender = Date.now()
        // just the essentials; gateway, DNS and the per-target details are in the popup
        const h = this.host
        const adapter = h.primaryAdapter
        const ip = adapter?.ipv4.find(a => a.address === h.primaryAddress) ?? adapter?.ipv4[0]
        const parts = [
            `<span class="gs-host-cell gs-host-name">${escapeHtml(h.hostname)}</span>`,
            `<span class="gs-host-cell">${escapeHtml(ip ? `${ip.address}${ip.prefix !== null ? `/${ip.prefix}` : ''}` : h.primaryAddress ?? 'no route')}</span>`,
        ]
        let title = 'Host and network: click for details'
        if (h.monitors.length) {
            const working = h.monitors.filter(m => !m.error)
            const series = working.map(m => m.samples)
            const minute = aggregate(series, 60, now)
            const recent = summarize(minute.slice(-10))
            const overall = summarize(minute)
            const q = working.length ? aggregateQuality(minute) : 'bad'
            const value = !working.length ? 'ping failed' : !recent.total ? '…' : recent.avg === null ? 'lost' : `${Math.round(recent.avg)} ms`
            parts.push(`<span class="gs-host-quality" data-quality="${q}"><i class="gs-host-dot"></i>${qualityGraphSvg(aggregate(series, BAR_SECONDS, now, BAR_STEP), BAR_SECONDS / BAR_STEP * 2, 14)}<span class="gs-host-ms">${escapeHtml(value)}</span></span>`)
            title = `Connection quality over the last ${BAR_SECONDS / 60} minutes, all ping targets together (${h.monitors.map(m => m.target).join(', ')})`
                + (overall.total ? `\nLast minute: ${ms(overall.avg)} average, ${overall.loss.toFixed(1)} % lost` : '')
                + '\nClick for details'
        }
        parts.push(`<span class="gs-host-chevron">${this.popup ? '▾' : '▴'}</span>`)
        this.element.innerHTML = parts.join('')
        this.element.title = title
    }

    /** All targets together over five minutes, with a legend for the colors */
    private aggregateCard (now: number): string {
        const working = this.host.monitors.filter(m => !m.error)
        if (!working.length) {
            return ''
        }
        const series = working.map(m => m.samples)
        const minute = aggregate(series, 60, now)
        const s = summarize(minute)
        const buckets = aggregate(series, 300, now)
        const q = aggregateQuality(minute)
        return `
            <div class="gs-host-mon gs-host-agg" data-quality="${q}">
                <div class="gs-host-mon-head">
                    <i class="gs-host-dot"></i><b>All targets</b>
                    <span class="muted">${s.total ? `${ms(s.avg)} average · ${s.loss.toFixed(1)} % lost in the last minute` : 'waiting for replies…'}</span>
                </div>
                ${qualityGraphSvg(buckets, 300, 44, 'gs-qgraph big')}
                <div class="muted small gs-host-legend">
                    <span><i class="good"></i>good</span>
                    <span><i class="warn"></i>slow or some lost</span>
                    <span><i class="bad"></i>no replies</span>
                    <span>· last 5 minutes · scale 0–${niceScale(Math.max(0, ...buckets.map(b => b.rtt ?? 0)))} ms</span>
                </div>
            </div>`
    }

    /** The popup's live content; the header with its buttons is not redrawn */
    private renderPopup (): void {
        if (!this.popup || !this.popupBody) {
            return
        }
        const h = this.host
        const primary = h.primaryAdapter
        const title = this.popup.querySelector('.gs-host-popup-title')!
        title.innerHTML = `<b>${escapeHtml(h.hostname)}</b>${primary ? ` <span>${escapeHtml(primary.name)}${h.primaryAddress ? ` · ${escapeHtml(h.primaryAddress)}` : ''}</span>` : ''}`

        const row = (label: string, value: string) => `<tr><td>${label}</td><td>${value ? escapeHtml(value) : '—'}</td></tr>`
        const adapters = h.adapters.map(a => `
            <tr class="${a === primary ? 'primary' : ''}">
                <td>${escapeHtml(a.name)}${a.speedMbps ? `<div class="muted">${a.speedMbps} Mb/s</div>` : ''}</td>
                <td>${a.ipv4.map(ip => `<div>${escapeHtml(ip.address)}${ip.prefix !== null ? `<span class="muted">/${ip.prefix}</span>` : ''}</div>`).join('')}
                    ${a.ipv6.map(ip => `<div class="muted small">${escapeHtml(ip)}</div>`).join('')}</td>
                <td class="muted small">${a.mac ? escapeHtml(a.mac) : ''}</td>
            </tr>`).join('')

        const monitors = h.monitors.map(m => {
            const s = pingStats(m.samples.slice(-60))
            const all = pingStats(m.samples)
            const q = m.error ? 'bad' : quality(m.samples)
            const recentOutages = outages(m.samples).slice(-3).reverse()
            return `
                <div class="gs-host-mon" data-quality="${q}">
                    <div class="gs-host-mon-head">
                        <i class="gs-host-dot"></i><b>${escapeHtml(m.target)}</b>
                        <span class="muted">${m.error ? escapeHtml(m.error) : m.samples.length ? `stable for ${formatDuration(all.stableFor)}` : 'waiting for replies…'}</span>
                    </div>
                    ${sparklineSvg(m, 300, 44, Math.min(300, Math.max(30, m.samples.length)))}
                    <div class="muted small">${m.samples.length >= 300 ? 'last 5 minutes' : `since the monitor started (${formatDuration(m.samples.length)})`}</div>
                    <table>
                        <tr><td>Last</td><td>${m.samples.length && s.last === null ? 'lost' : ms(s.last, 0)}</td><td>Jitter (1 min)</td><td>${ms(s.jitter)}</td></tr>
                        <tr><td>Avg (1 min)</td><td>${ms(s.avg)}</td><td>Loss (1 min)</td><td>${s.loss.toFixed(1)} %</td></tr>
                        <tr><td>Min / max</td><td>${s.min === null ? '—' : `${s.min.toFixed(0)} / ${s.max!.toFixed(0)} ms`}</td><td>Since start</td><td>${m.lost} of ${m.sent} lost</td></tr>
                    </table>
                    ${recentOutages.length ? `<div class="small"><span class="muted">Outages</span> ${recentOutages.map(o => `${new Date(o.start).toLocaleTimeString()} (${o.lost} lost${o.end === null ? ', ongoing' : ''})`).join(' · ')}</div>` : ''}
                </div>`
        }).join('')

        this.popupBody.innerHTML = `
            ${h.adapterError ? `<div class="gs-host-warn">${escapeHtml(h.adapterError)}</div>` : ''}
            <div class="gs-host-popup-grid">
                <section>
                    <h6>Addresses</h6>
                    <table class="gs-host-adapters">${adapters || '<tr><td class="muted">No adapters with an address</td></tr>'}</table>
                </section>
                <section>
                    <h6>Routing and DNS</h6>
                    <table>
                        ${row('Default gateway', primary?.gateways.join(', ') ?? '')}
                        ${row('DNS servers', primary?.dnsServers.join(', ') ?? '')}
                        ${row('Resolvers in use', h.resolvers.join(', '))}
                        ${row('DNS suffix', primary?.dnsSuffix ?? '')}
                        ${row('Search list', h.searchDomains.join(', '))}
                        ${row('DHCP', primary ? primary.dhcp ? `yes, from ${primary.dhcpServer ?? 'unknown'}` : 'no (static)' : '')}
                    </table>
                </section>
            </div>
            <h6>Connection stability <span class="muted">· one probe a second to each target</span></h6>
            ${this.aggregateCard(Date.now())}
            <div class="gs-host-popup-monitors">${monitors || '<div class="muted">The ping monitor is off (Settings → Toolbox).</div>'}</div>`
    }
}
