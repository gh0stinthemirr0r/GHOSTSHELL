import type { HistoryService } from 'ghostshell-ghostline'
import { previewInput } from './reviewTargets'

/** A disposable event browser. It has no terminal, session-write or command submission API. */
export function draftHistory (
    host: HTMLElement, history: HistoryService, scope: string, label: string, current: () => boolean,
    choose: (draft: string|null) => void,
): () => void {
    const panel = document.createElement('section')
    panel.className = 'gs-recall'
    panel.setAttribute('aria-label', 'Saved drafts for this target')
    panel.innerHTML = '<div class="gs-recall-head"><strong>Draft history</strong><span class="gs-recall-scope"></span>' +
        '<button type="button" class="gs-recall-back">Close</button></div>' +
        '<div class="gs-recall-filters"><input type="search" autocomplete="off" spellcheck="false" maxlength="128" aria-label="Find saved drafts" placeholder="Search commands">' +
        '<input type="text" autocomplete="off" spellcheck="false" maxlength="64" aria-label="Filter by exact ticket" placeholder="Exact ticket">' +
        '<label><input type="checkbox"> Favorites</label></div>' +
        '<div class="gs-recall-events"></div><div class="gs-recall-status" role="status"></div>' +
        '<small>Choose a row to fill the draft. Review separately before sending. Ticket labels are private recall metadata.</small>'
    host.appendChild(panel)
    panel.querySelector('.gs-recall-scope')!.textContent = previewInput(label)
    const command = panel.querySelector<HTMLInputElement>('input[type="search"]')!
    const ticket = panel.querySelector<HTMLInputElement>('input[type="text"]')!
    const favorites = panel.querySelector<HTMLInputElement>('input[type="checkbox"]')!
    const rows = panel.querySelector<HTMLElement>('.gs-recall-events')!
    const status = panel.querySelector<HTMLElement>('.gs-recall-status')!
    let limit = 40
    let disposed = false
    const permitted = () => !disposed && panel.isConnected && !history.paused && !history.lastError && current()
    const close = () => { if (!disposed) { choose(null) } }
    const control = (label: string, run: () => void) => {
        const button = document.createElement('button')
        button.type = 'button'
        button.textContent = label
        button.addEventListener('click', () => {
            if (permitted() && button.isConnected) { run() } else { close() }
        })
        return button
    }
    const render = () => {
        if (!permitted()) { close(); return }
        const matches = history.store.search(command.value, {
            scope, ticket: ticket.value.trim() || undefined, events: true, favorites: favorites.checked, limit: limit + 1,
        })
        rows.replaceChildren()
        const count = Math.min(limit, matches.length)
        status.textContent = count ? 'Showing ' + count + (count === 1 ? ' event' : ' events') : 'No matching history for this target'
        for (const { entry } of matches.slice(0, limit)) {
            const row = document.createElement('div')
            row.className = 'gs-recall-row'
            const present = () => history.store.entries.some(e =>
                e.id === entry.id && e.scope === scope && e.command === entry.command && e.ticket === entry.ticket)
            const pick = control(previewInput(entry.command), () => {
                if (present()) { choose(entry.command) } else { render() }
            })
            pick.className = 'gs-recall-pick'
            const time = document.createElement('small')
            time.textContent = new Date(entry.time).toLocaleString()
            const pin = control(entry.pinned ? '★' : '☆', () => {
                if (!present()) { render(); return }
                // Pinning uses the event under review, even when a command was repeated.
                const saved = history.setPin(entry.id!, scope, !!entry.pinned)
                render()
                if (!saved) { status.textContent = 'History changed. Review the event again.' }
            })
            pin.setAttribute('aria-label', entry.pinned ? 'Unpin event' : 'Pin event')
            pin.setAttribute('aria-pressed', String(!!entry.pinned))
            const tag = document.createElement('input')
            tag.type = 'text'
            tag.autocomplete = 'off'
            tag.spellcheck = false
            tag.maxLength = 64
            tag.placeholder = 'Ticket'
            tag.value = entry.ticket ?? ''
            tag.setAttribute('aria-label', 'Ticket for event ' + time.textContent)
            const save = control('Save', () => {
                const value = tag.value.trim()
                if (value && !/^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,63}$/.test(value)) {
                    status.textContent = 'Use a ticket ID with letters, digits, dot, dash, slash or underscore.'
                    return
                }
                const saved = present() && history.setTicket(entry.id!, scope, entry.ticket ?? '', value)
                render()
                status.textContent = saved ? (value ? 'Ticket saved for one event.' : 'Ticket removed.') :
                    'Ticket rejected or history changed. Review the event again.'
            })
            save.title = 'Clear the ticket and save to detach it.'
            tag.addEventListener('keydown', event => {
                if (event.key === 'Enter') { event.preventDefault(); save.click() }
            })
            row.append(pin, pick, time, tag, save)
            rows.appendChild(row)
        }
        if (matches.length > limit && limit < 400) {
            rows.appendChild(control('Show more', () => { limit += 40; render() }))
        } else if (matches.length > limit) {
            status.textContent += ' · Narrow the search to see older entries.'
        }
    }
    panel.addEventListener('keydown', event => {
        event.stopPropagation()
        if (event.key === 'Escape' || (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === 'r')) {
            event.preventDefault()
            close()
        } else if ((event.target === command || event.target === ticket) && ['Enter', 'ArrowDown'].includes(event.key)) {
            event.preventDefault()
            if (permitted()) { rows.querySelector<HTMLElement>('.gs-recall-pick')?.focus() } else { close() }
        }
    })
    panel.querySelector('.gs-recall-back')!.addEventListener('click', close)
    for (const input of [command, ticket, favorites]) {
        input.addEventListener('input', () => { limit = 40; rows.scrollTop = 0; render() })
    }
    render()
    command.focus()
    return () => {
        disposed = true
        for (const field of Array.from(panel.querySelectorAll('input'))) { field.value = '' }
        panel.replaceChildren()
        panel.remove()
    }
}
