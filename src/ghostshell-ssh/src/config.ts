import { ConfigProvider } from 'ghostshell-core'

/** @hidden */
export class SSHConfigProvider extends ConfigProvider {
    defaults = {
        ssh: {
            warnOnClose: false,
            winSCPPath: null,
            agentType: 'auto',
            agentPath: null,
            x11Display: null,
            knownHosts: [],
            identityObservations: [],
            minimumPolicy: null,
            requirePQHost: false,
            requirePQCA: false,
            requirePQUser: false,
            require256: false,
            verifyHostKeys: true,
            trustedHostCAs: '',
            revokedUserKeys: '',
            revokedHostKeys: '',
            rejectChangedHostKeys: false,
        },
        hotkeys: {
            'restart-ssh-session': [],
            'launch-winscp': [],
            'open-sftp': [],
        },
    }

    platformDefaults = { }
}
