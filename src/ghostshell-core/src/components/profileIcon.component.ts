/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Component, Input } from '@angular/core'
import { BaseComponent } from './base.component'
import { profileIconClass, profileIconImage } from '../profileIcon'

/** @hidden */
@Component({
    selector: 'profile-icon',
    templateUrl: './profileIcon.component.pug',
    styleUrls: ['./profileIcon.component.scss'],
})
export class ProfileIconComponent extends BaseComponent {
    image: string|null = null
    iconClass = 'fas fa-terminal'

    @Input() set icon (value: string|undefined) {
        this.image = profileIconImage(value)
        this.iconClass = profileIconClass(value)
    }
    @Input() color?: string
}
