import { Component, Input } from '@angular/core'
import { NgbActiveModal } from '@ng-bootstrap/ng-bootstrap'
import { ConnectionBadge } from '../connectionSecurity'

/** One connection of a tab's chain: the tab's own, then each jump host */
export interface ConnectionSecurityHop {
    title: string
    badge: ConnectionBadge|null
    lines: string[]
}

/** @hidden */
@Component({
    templateUrl: './connectionSecurityModal.component.pug',
})
export class ConnectionSecurityModalComponent {
    @Input() hops: ConnectionSecurityHop[] = []

    constructor (
        public modalInstance: NgbActiveModal,
    ) { }
}
