import { Injectable } from '@angular/core'
import { BaseTabComponent, MenuItemOptions, NotificationsService, PlatformService, TabContextMenuItemProvider } from 'ghostshell-core'
import { PasswordStorageService, SSHTabComponent } from 'ghostshell-ssh'

/** The terminal byte stream is untrusted. Only this local menu can request a saved password. */
@Injectable()
export class SSHCredentialMenu extends TabContextMenuItemProvider {
    constructor (
        private storage: PasswordStorageService,
        private platform: PlatformService,
        private notifications: NotificationsService,
    ) { super() }

    async getItems (tab: BaseTabComponent): Promise<MenuItemOptions[]> {
        if (!(tab instanceof SSHTabComponent)) {
            return []
        }
        const connection = tab.sshSession
        const shell = tab.session
        const account = connection?.authUsername
        const epoch = tab.inputEpoch
        if (tab.inputBlocked || !connection?.open || !shell?.open || !account) {
            return []
        }
        const profile = { ...connection.profile, options: { ...connection.profile.options } }
        const destination = `${account}@${profile.options.host}:${profile.options.port ?? 22}`
        const active = () => !tab.inputBlocked && tab.inputEpoch === epoch && tab.sshSession === connection && tab.session === shell && shell.open &&
            connection.open && connection.authUsername === account
        return [{
            label: 'Send saved SSH password…',
            click: async () => {
                if (!active()) {
                    return
                }
                const result = await this.platform.showMessageBox({
                    type: 'warning',
                    message: `Send the saved password for ${destination}?`,
                    detail: 'The program running in this shell will receive the password followed by Enter.',
                    buttons: ['Cancel', 'Send password'],
                    defaultId: 0,
                    cancelId: 0,
                })
                if (result.response !== 1 || !active()) {
                    return
                }
                try {
                    const password = await this.storage.loadPassword(profile, account)
                    if (!active()) {
                        return
                    }
                    if (!password) {
                        this.notifications.error(`No saved SSH password for ${destination}`)
                        return
                    }
                    // Send only to this still-open channel, bypassing broadcast and input recording.
                    shell.write(Buffer.from(password + '\r'))
                } catch {
                    this.notifications.error(`Could not send the saved password for ${destination}`)
                }
            },
        }]
    }
}
