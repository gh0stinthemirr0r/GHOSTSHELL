import { Component, ViewChild, ElementRef, OnInit, OnDestroy } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { Observable, Subscription } from 'rxjs'
import { PlatformService } from '../api/platform'

/**
 * Unlocks GhostVault in place: the passphrase is stretched with Argon2id while the dialog
 * shows progress, and a wrong passphrase is reported without closing it.
 * @hidden
 */
@Component({
    templateUrl: './unlockVaultModal.component.pug',
})
export class UnlockVaultModalComponent implements OnInit, OnDestroy {
    passphrase = ''
    rememberFor = 1
    rememberOptions = [1, 5, 15, 60, 1440, 10080]
    busy = false
    progress: number|null = null
    error: string|null = null
    legacy = false
    kdfSummary = ''
    title = 'GhostVault is locked'
    /** Why the passphrase is asked for again (confirmation mode) */
    detail: string|null = null
    /** Re-confirmation of an already unlocked vault: nothing is remembered */
    confirmOnly = false
    progress$: Observable<number|null>|null = null
    attempt: ((passphrase: string, rememberFor: number) => Promise<any>)|null = null
    recover: ((kit: string, rememberFor: number) => Promise<any>)|null = null
    @ViewChild('input') input: ElementRef
    private subscription: Subscription|null = null

    constructor (
        private modalInstance: NgbActiveModal,
        private platform: PlatformService,
    ) { }

    ngOnInit (): void {
        const stored = window.localStorage.vaultRememberPassphraseFor
        if (stored === undefined || stored === null || stored === '') {
            this.rememberFor = 1
        } else {
            const parsed = parseInt(stored, 10)
            this.rememberFor = isNaN(parsed) ? 1 : parsed
        }
        this.subscription = this.progress$?.subscribe(p => {
            this.progress = p
        }) ?? null
        setTimeout(() => {
            this.input?.nativeElement.focus()
        })
    }

    ngOnDestroy (): void {
        this.passphrase = ''
        this.attempt = this.recover = null
        this.subscription?.unsubscribe()
    }

    async ok (): Promise<void> {
        if (!this.passphrase || this.busy || !this.attempt) {
            return
        }
        if (!this.confirmOnly) {
            window.localStorage.vaultRememberPassphraseFor = this.rememberFor
        }
        await this.run(() => this.attempt!(this.passphrase, this.rememberFor))
    }

    async useRecoveryKit (): Promise<void> {
        if (!this.recover || this.busy) {
            return
        }
        const transfers = await this.platform.startUpload()
        if (!transfers.length) {
            return
        }
        const file = transfers[0]
        try {
            if (file.getSize() > 1024 * 1024) { this.error = 'Recovery kit is too large'; return }
            const bytes = await file.readAll()
            try {
                if (this.recover) {
                    const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8')
                    await this.run(() => this.recover!(text, this.rememberFor))
                }
            } finally { bytes.fill(0) }
        } finally { file.close() }
    }

    private async run (fn: () => Promise<any>): Promise<void> {
        this.busy = true
        this.error = null
        try {
            const result = await fn()
            this.passphrase = ''
            this.modalInstance.close(result)
        } catch (e) {
            this.error = e?.message ?? String(e)
            this.passphrase = ''
            setTimeout(() => this.input?.nativeElement.focus())
        } finally {
            this.busy = false
        }
    }

    cancel (): void {
        if (!this.busy) {
            this.passphrase = ''
            this.modalInstance.close(null)
        }
    }

    getRememberForDisplay (rememberOption: number): string {
        if (rememberOption >= 1440) {
            return `${Math.round(rememberOption/1440*10)/10} day`
        } else if (rememberOption >= 60) {
            return `${Math.round(rememberOption/60*10)/10} hour`
        } else {
            return `${rememberOption} min`
        }
    }
}
