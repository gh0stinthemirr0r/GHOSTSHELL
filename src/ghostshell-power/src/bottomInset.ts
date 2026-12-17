/**
 * Bars docked at the bottom of the window (broadcast command window, button bar). The app
 * shrinks by their total height so nothing is covered; the command window sits at the very
 * bottom and the button bar above it.
 */
const heights = new Map<string, number>()

export function setBottomBar (id: 'command-window' | 'button-bar', height: number): void {
    if (height > 0) {
        heights.set(id, height)
    } else {
        heights.delete(id)
    }
    const total = [...heights.values()].reduce((a, b) => a + b, 0)
    const style = document.body.style
    style.setProperty('--gs-bottom-inset', `${total}px`)
    style.setProperty('--gs-button-bar-bottom', `${heights.get('command-window') ?? 0}px`)
    document.body.classList.toggle('gs-bottom-bars', total > 0)
    setTimeout(() => window.dispatchEvent(new Event('resize')))
}
