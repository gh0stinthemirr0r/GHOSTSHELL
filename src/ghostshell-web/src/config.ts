import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class WebConfigProvider extends ConfigProvider {
    defaults = {
        web: {
            preventAccidentalTabClosure: false,
        },
    }
}
