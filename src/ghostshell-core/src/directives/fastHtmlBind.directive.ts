import { Directive, Input, ElementRef, OnChanges, SecurityContext } from '@angular/core'
import { DomSanitizer } from '@angular/platform-browser'
import { PlatformService } from '../api/platform'
import { profileIconImage } from '../profileIcon'

/** @hidden */
@Directive({
    selector: '[fastHtmlBind]',
})
export class FastHtmlBindDirective implements OnChanges {
    @Input() fastHtmlBind?: string
    private _lastValue?: string

    constructor (
        private el: ElementRef,
        private platform: PlatformService,
        private sanitizer: DomSanitizer,
    ) { }

    ngOnChanges (): void {
        if (this.fastHtmlBind === this._lastValue) {
            return
        }
        this._lastValue = this.fastHtmlBind
        const source = this.fastHtmlBind ?? ''
        const icon = profileIconImage(source)
        if (icon) {
            const img = document.createElement('img')
            img.alt = ''
            img.draggable = false
            img.src = icon
            this.el.nativeElement.replaceChildren(img)
            return
        }
        this.el.nativeElement.innerHTML = this.sanitizer.sanitize(SecurityContext.HTML, source) ?? ''
        for (const link of this.el.nativeElement.querySelectorAll('a')) {
            link.addEventListener('click', event => {
                event.preventDefault()
                if (/^https?:\/\//i.test(link.href)) {
                    this.platform.openExternal(link.href)
                }
            })
        }
    }
}
