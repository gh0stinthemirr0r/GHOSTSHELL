import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class ToolboxConfigProvider extends ConfigProvider {
    defaults = {
        toolbox: {
            netTools: {
                enabled: true,
                scanner: {
                    maxConcurrency: 64,
                    rateLimitPerSec: 200,
                    // scanning beyond private ranges asks every time
                    requireConsentOutsidePrivate: true,
                },
            },
            servers: {
                enabled: true,
                http: { bind: '127.0.0.1', port: 8080, root: '', listing: false, autoStopMinutes: 30 },
                tftp: { bind: '127.0.0.1', port: 69, root: '', allowWrite: false, maxFileMegabytes: 64, autoStopMinutes: 30 },
            },
            xserver: {
                server: 'auto',
                mode: 'multiwindow',
                clipboard: true,
                accessControl: true,
                setDisplay: true,
            },
            hud: {
                enabled: true,
                intervalSeconds: 5,
                pauseWhenHidden: true,
                thresholds: {
                    cpu: { warn: 80, crit: 95 },
                    mem: { warn: 85, crit: 95 },
                    disk: { warn: 85, crit: 95 },
                },
            },
            host: {
                // the host and network overview: status bar and ping monitors
                enabled: true,
                statusBar: true,
                pingMonitor: true,
                pingTargets: [],
            },
            containers: {
                docker: true,
                podman: true,
                // the current kubectl context may be a shared or production cluster: opt in
                kubernetes: false,
            },
        },
    }

    platformDefaults = { }
}
