/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
import { Component, Inject, Injector, Optional, Type } from '@angular/core'
import { TranslateService } from '@ngx-translate/core'
import { BaseTabComponent } from './baseTab.component'
import { ConfigService } from '../services/config.service'
import { LocaleService } from '../services/locale.service'
import { WelcomeSectionProvider } from '../api/welcomeSection'

/** @hidden */
@Component({
    selector: 'welcome-page',
    templateUrl: './welcomeTab.component.pug',
    styleUrls: ['./welcomeTab.component.scss'],
})
export class WelcomeTabComponent extends BaseTabComponent {
    enableGlobalHotkey = true
    allLanguages = LocaleService.allLanguages
    /** sections added by plugins (WelcomeSectionProvider), in weight order */
    sections: Type<unknown>[]

    constructor (
        public config: ConfigService,
        public locale: LocaleService,
        translate: TranslateService,
        injector: Injector,
        @Optional() @Inject(WelcomeSectionProvider) sectionProviders: WelcomeSectionProvider[]|null,
    ) {
        super(injector)
        this.setTitle(translate.instant('Welcome'))
        this.sections = [...sectionProviders ?? []].sort((a, b) => a.weight - b.weight).map(p => p.getComponentType())
    }

    async closeAndDisable () {
        this.config.store.enableWelcomeTab = false
        this.config.store.pluginBlacklist = []
        if (!this.enableGlobalHotkey) {
            this.config.store.hotkeys['toggle-window'] = []
        }
        await this.config.save()
        this.destroy()
    }
}
