/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Component, Input } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { NotificationsService } from 'ghostshell-core'
import { KnownHost, KnownHostSelector, SSHKnownHostsService } from '../services/sshKnownHosts.service'

/** @hidden */
@Component({
    templateUrl: './hostKeyPromptModal.component.pug',
})
export class HostKeyPromptModalComponent {
    @Input() selector: KnownHostSelector
    @Input() digest: string
    knownHost: KnownHost|null
    saving = false
    isMismatched = false
    isUnknown = false
    /** Key types this host is trusted with already, when it now presents a key of another type */
    otherKnownTypes: string[] = []

    constructor (
        private notifications: NotificationsService,
        private knownHosts: SSHKnownHostsService,
        private modalInstance: NgbActiveModal,
    ) { }

    ngOnInit () {
        this.knownHost = this.knownHosts.getFor(this.selector)
        if (!this.knownHost) {
            this.isUnknown = true
            this.otherKnownTypes = this.knownHosts.typesFor(this.selector.host, this.selector.port, this.selector.scope).filter(t => t !== this.selector.type)
        } else if (this.knownHost.digest !== this.digest) {
            this.isMismatched = true
        }
    }

    accept () {
        this.modalInstance.close('accepted once')
    }

    async acceptAndSave () {
        if (this.saving) { return }
        this.saving = true
        try {
            await this.knownHosts.store(this.selector, this.digest, this.knownHost?.digest ?? null)
            this.modalInstance.close('accepted and pinned')
        } catch { this.notifications.error('Could not persist this host key. Review the current pin and reconnect.') }
        finally { this.saving = false }
    }

    cancel () {
        this.modalInstance.close(false)
    }
}
