/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { marker as _ } from '@biesbjerg/ngx-translate-extract-marker'
import { marked } from '../../node_modules/marked/lib/marked.esm.js'
import { Component, Injector, SecurityContext } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'
import { BaseTabComponent, TranslateService } from 'ghostshell-core'
import { RELEASE_NOTES } from '../releaseNotes'

export interface Release {
    name: string
    version: string
    content: string
    date: Date
}

/** @hidden */
@Component({
    selector: 'release-notes-tab',
    templateUrl: './releaseNotesTab.component.pug',
    styleUrls: ['./releaseNotesTab.component.scss'],
})
export class ReleaseNotesComponent extends BaseTabComponent {
    releases: Release[] = []
    lastPage = 1

    constructor (translate: TranslateService, injector: Injector, private domSanitizer: DomSanitizer) {
        super(injector)
        this.setTitle(translate.instant(_('Release notes')))
        this.loadReleases(1)
    }

    async loadReleases (page) {
        // GHOSTSHELL ships its release notes with the app; there is no remote feed to page through.
        if (page !== 1) {
            return
        }
        this.releases = RELEASE_NOTES.map(r => ({
            name: r.name,
            version: r.version,
            content: this.domSanitizer.sanitize(SecurityContext.HTML, marked(r.markdown)) ?? '',
            date: new Date(r.date),
        }))
        this.lastPage = page
    }

    onScrolled () {
        this.loadReleases(this.lastPage + 1)
    }

}
