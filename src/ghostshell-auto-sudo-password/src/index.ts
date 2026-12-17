/* eslint-disable @typescript-eslint/no-extraneous-class */
import { NgModule } from '@angular/core'
import { TabContextMenuItemProvider } from 'ghostshell-core'

import { SSHCredentialMenu } from './credentialMenu'

@NgModule({
    providers: [
        { provide: TabContextMenuItemProvider, useClass: SSHCredentialMenu, multi: true },
    ],
})
export default class AutoSudoPasswordModule { }
