import { WORKER_BOOTSTRAP } from './workerBootstrap'

/** Each run owns an opaque browser origin. Only this port reaches the workbench. */
export class ScriptWorker {
    private frame = document.createElement('iframe')
    private channel = new MessageChannel()
    private timeout: ReturnType<typeof setTimeout>

    constructor (network: boolean, onMessage: (message: any) => void) {
        this.frame.hidden = true
        this.frame.setAttribute('sandbox', 'allow-scripts')
        this.frame.referrerPolicy = 'no-referrer'
        this.frame.src = new URL('../assets/script-worker.html', document.baseURI).href
        this.channel.port1.onmessage = ({ data }) => {
            if (data?.type === 'worker-ready') {
                clearTimeout(this.timeout)
            } else {
                onMessage(data)
            }
        }
        this.frame.onload = () => {
            this.frame.onload = null
            this.frame.contentWindow?.postMessage({ bootstrap: WORKER_BOOTSTRAP, network }, '*', [this.channel.port2])
        }
        this.timeout = setTimeout(() => onMessage({ type: 'failed', message: 'The isolated script worker could not start' }), 10000)
        document.body.appendChild(this.frame)
    }

    postMessage (message: any): void {
        this.channel.port1.postMessage(message)
    }

    terminate (): void {
        clearTimeout(this.timeout)
        this.frame.onload = null
        this.channel.port1.close()
        this.channel.port2.close()
        this.frame.remove()
    }
}
