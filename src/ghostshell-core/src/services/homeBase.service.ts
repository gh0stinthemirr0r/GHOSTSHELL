import { Injectable, Inject } from '@angular/core'
import { ConfigService } from './config.service'
import { NotificationsService } from './notifications.service'
import { PlatformService, BOOTSTRAP_DATA, BootstrapData, HostAppService } from '../api'

/**
 * Home-base links and diagnostics.
 *
 * GHOSTSHELL privacy default (F-807): no usage analytics are collected. The upstream
 * Tabby build shipped a Mixpanel tracker keyed to the upstream project; it has been
 * removed. `enableAnalytics()` is kept as a no-op for plugin/API compatibility.
 */
@Injectable({ providedIn: 'root' })
export class HomeBaseService {
    appVersion: string

    /** @hidden */
    private constructor (
        private config: ConfigService,
        private platform: PlatformService,
        private hostApp: HostAppService,
        private notifications: NotificationsService,
        @Inject(BOOTSTRAP_DATA) private bootstrapData: BootstrapData,
    ) {
        this.appVersion = platform.getAppVersion()
    }

    /** Opens the GHOSTSHELL documentation bundled with the app */
    openDocumentation (): void {
        this.platform.openDocumentation()
    }

    /** Kept for API compatibility with Tabby plugins; opens the documentation */
    openGitHub (): void {
        this.openDocumentation()
    }

    /** Opens the upstream project GHOSTSHELL is built on (MIT attribution) */
    openUpstream (): void {
        this.platform.openExternal('https://github.com/Eugeny/tabby')
    }

    getDiagnostics (): string {
        let body = `GHOSTSHELL ${this.appVersion}\n`
        body += `Platform: ${this.hostApp.platform} ${process.arch} ${this.platform.getOSRelease()}\n`
        const plugins = this.bootstrapData.installedPlugins.filter(x => !x.isBuiltin).map(x => x.name)
        body += `Plugins: ${plugins.join(', ') || 'none'}\n`
        body += `Frontend: ${this.config.store.terminal?.frontend}\n`
        body += `Theme pack: ${this.config.store.appearance?.themePack ?? 'n/a'}\n`
        return body
    }

    /** Copies a diagnostic summary for a bug report (no data leaves the machine) */
    reportBug (): void {
        this.platform.setClipboard({ text: this.getDiagnostics() })
        this.notifications.info('Diagnostic details copied to the clipboard', 'Paste them into your bug report')
    }

    /** @deprecated GHOSTSHELL collects no analytics; retained as a no-op */
    enableAnalytics (): void {
        // intentionally empty
    }
}
