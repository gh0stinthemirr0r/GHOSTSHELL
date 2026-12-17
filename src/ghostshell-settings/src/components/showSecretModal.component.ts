import { Component, Input } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { ConfigService, NotificationsService, PlatformService, VaultFileSecret, VaultService } from 'ghostshell-core'
import { createHash } from 'crypto'
import { Subscription } from 'rxjs'

/** @hidden */
@Component({
    templateUrl: './showSecretModal.component.pug',
})
export class ShowSecretModalComponent {
    @Input() title: string
    @Input() secret: VaultFileSecret
    private readonly lock: Subscription

    constructor (
        public modalInstance: NgbActiveModal,
        private notifications: NotificationsService,
        private platform: PlatformService,
        private config: ConfigService,
        private vault: VaultService,
    ) {
        this.lock = this.vault.locked$.subscribe(() => this.close())
    }

    ngOnDestroy (): void {
        this.lock.unsubscribe()
        if (this.secret) { this.secret.value = '' }
    }

    close (): void {
        this.modalInstance.dismiss()
    }

    async copySecret (): Promise<void> {
        if (!this.vault.isOpen()) { this.close(); return }
        const epoch = this.vault.lockEpoch
        const expected = createHash('sha256').update(this.secret.value).digest('hex')
        try {
            await this.platform.setClipboard({ text: this.secret.value })
        } catch {
            this.notifications.error('Unable to copy secret')
            return
        }
        const seconds = this.config.store.security?.clipboardClearSeconds ?? 30
        // Retain a comparison digest only. A clipboard change made elsewhere must survive lock.
        const platform = this.platform
        const notifications = this.notifications
        const erase = () => platform.clearClipboardIfMatching(expected).catch(() => notifications.error('Clipboard unavailable. Clear the copied secret manually.'))
        if (epoch !== this.vault.lockEpoch || !this.vault.isOpen()) { await erase(); return }
        const clear = () => {
            sub.unsubscribe()
            if (timer) { clearTimeout(timer) }
            void erase()
        }
        const sub = this.vault.locked$.subscribe(clear)
        const timer = seconds > 0 ? setTimeout(clear, seconds * 1000) : null
        this.notifications.info(seconds > 0 ? `Copied. Clears on lock or after ${seconds} seconds.` : 'Copied. Clears on lock.')
    }
}
