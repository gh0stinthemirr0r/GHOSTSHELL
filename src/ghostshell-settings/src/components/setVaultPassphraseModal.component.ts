import { Component, ViewChild, ElementRef } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'

/** @hidden */
@Component({
    templateUrl: './setVaultPassphraseModal.component.pug',
})
export class SetVaultPassphraseModalComponent {
    prompt = ''
    passphrase: string
    confirmation = ''
    error = ''
    showPassphrase = false
    @ViewChild('input') input: ElementRef

    constructor (
        private modalInstance: NgbActiveModal,
    ) { }

    ngOnInit (): void {
        setTimeout(() => {
            this.input?.nativeElement.focus()
        })
    }

    ok (): void {
        if (!this.passphrase || this.passphrase !== this.confirmation) {
            this.error = 'Enter the same nonempty passphrase twice.'
            return
        }
        this.modalInstance.close(this.passphrase)
    }

    ngOnDestroy (): void {
        this.passphrase = this.confirmation = ''
    }

    cancel (): void {
        this.modalInstance.close(null)
    }
}
