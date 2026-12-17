// The sandbox exposes no renderer API. Only the main process can deliver a snapshot.
const { ipcRenderer } = require('electron')
let worker
ipcRenderer.once('observer:extension', (_event, name, source) => {
    document.querySelector('h1').textContent = name
    const url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }))
    try {
        worker = new Worker(url)
    } finally { URL.revokeObjectURL(url) }
    worker.onmessage = ({ data }) => {
        if (typeof data === 'string') { document.getElementById('output').textContent = data.slice(0, 65536) }
    }
    worker.onerror = () => {
        worker.terminate()
        document.getElementById('output').textContent = 'The extension stopped after an error.'
    }
})
ipcRenderer.on('observer:snapshot', (_event, identity, text) => {
    document.getElementById('identity').textContent = identity
    if (worker) {
        worker.postMessage({ type: 'output', text })
        return
    }
    const output = document.getElementById('output')
    const atEnd = output.scrollHeight - output.scrollTop - output.clientHeight < 8
    output.textContent = text
    if (atEnd) {
        output.scrollTop = output.scrollHeight
    }
})
