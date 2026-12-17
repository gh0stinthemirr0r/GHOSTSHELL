import * as path from 'path'
import * as fs from 'fs'
import * as electron from 'electron'

const appPath = path.dirname(electron.app.getPath('exe'))

const portableData = path.join(appPath, 'data')
if (process.env.GHOSTSHELL_USER_DATA_DIRECTORY) {
    // isolated profile (tab recovery, local storage, caches) for tests and side-by-side runs
    electron.app.setPath('userData', path.resolve(process.env.GHOSTSHELL_USER_DATA_DIRECTORY))
} else if (fs.existsSync(portableData)) {
    console.log('reset user data to ' + portableData)
    electron.app.setPath('userData', portableData)
}
