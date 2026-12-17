import { Type } from '@angular/core'

/**
 * Extend to add a section to the welcome tab, so a new user can set things up right away (the
 * themes plugin adds its theme and effects choice). Sections show under the language choice,
 * lowest `weight` first. The component is created inside the welcome tab and can inject any
 * service; use `.form-line` rows to match the rest of the page.
 */
export abstract class WelcomeSectionProvider {
    weight = 0

    abstract getComponentType (): Type<unknown>
}
