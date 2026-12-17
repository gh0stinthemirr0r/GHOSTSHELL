import { Injectable, Type } from '@angular/core'
import { WelcomeSectionProvider } from 'ghostshell-core'
import { WelcomeThemeSectionComponent } from './components/welcomeThemeSection.component'

/** Theme and effects choice on the welcome tab @hidden */
@Injectable()
export class NeonGridWelcomeSectionProvider extends WelcomeSectionProvider {
    weight = 0

    getComponentType (): Type<unknown> {
        return WelcomeThemeSectionComponent
    }
}
