import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
    importCsv, importMobaXterm, importPuttyRegistry, importSecureCrtFiles, importSecureCrtXml, importWindowsTerminal,
    importWinScpIni, importWinScpRegistry, parseSshCommand, sessionKey, stripJsonComments,
} from '../src/importers/sessionImporters.ts'

const raw = String.raw

describe('session importers (F-309)', () => {
    it('SecureCRT session folders', () => {
        const result = importSecureCrtFiles([
            {
                path: raw`Datacenter\Network\core-sw1.ini`,
                text: [
                    'S:"Protocol Name"=SSH2',
                    'S:"Hostname"=10.0.0.5',
                    'S:"Username"=admin',
                    'D:"[SSH2] Port"=00000016',
                    raw`S:"Identity Filename V2"=C:\Users\me\.ssh\id_ed25519::rawkey`,
                    'S:"Password V2"=02:abcdef0123456789',
                    'Z:"Login Script V3"=00000000',
                ].join('\r\n'),
            },
            { path: 'Datacenter/old-switch.ini', text: 'S:"Protocol Name"=Telnet\nS:"Hostname"=switch.local\nD:"Port"=00000017\n' },
            { path: 'console.ini', text: 'S:"Protocol Name"=Serial\nS:"Com Port"=COM3\nD:"Baud Rate"=0001c200\n' },
            { path: 'legacy.ini', text: 'S:"Protocol Name"=RLogin\nS:"Hostname"=old\n' },
            { path: raw`Datacenter\__FolderData__.ini`, text: 'S:"Description"=x' },
            { path: 'Default.ini', text: 'S:"Protocol Name"=SSH2\nS:"Hostname"=\n' },
        ])
        assert.deepEqual(result.sessions, [
            { name: 'core-sw1', folder: ['Datacenter', 'Network'], type: 'ssh', host: '10.0.0.5', user: 'admin', port: 22, keyFile: raw`C:\Users\me\.ssh\id_ed25519` },
            { name: 'old-switch', folder: ['Datacenter'], type: 'telnet', host: 'switch.local', user: undefined, port: 23 },
            { name: 'console', folder: [], type: 'serial', serialPort: 'COM3', baudRate: 115200 },
        ])
        assert.deepEqual(result.skipped, [{ name: 'legacy', reason: 'RLogin sessions are not supported' }])
        assert.ok(!JSON.stringify(result).includes('abcdef'), 'passwords are never imported')
    })

    it('SecureCRT XML export', () => {
        const xml = `<?xml version="1.0" encoding="UTF-8"?>
<VanDyke version="3.0">
  <key name="Sessions">
    <key name="Lab &amp; Test">
      <key name="r1">
        <dword name="[SSH2] Port">2222</dword>
        <string name="Hostname">r1.lab</string>
        <string name="Protocol Name">SSH2</string>
        <string name="Username">netops</string>
      </key>
    </key>
    <key name="raw-dev">
      <string name="Hostname">10.9.9.9</string>
      <string name="Protocol Name">Raw</string>
      <dword name="Port">4001</dword>
    </key>
  </key>
  <key name="Global">
    <string name="Hostname">not-a-session</string>
  </key>
</VanDyke>`
        const result = importSecureCrtXml(xml)
        assert.deepEqual(result.sessions, [
            { name: 'r1', folder: ['Lab & Test'], type: 'ssh', host: 'r1.lab', user: 'netops', keyFile: undefined, port: 2222 },
            { name: 'raw-dev', folder: [], type: 'socket', host: '10.9.9.9', user: undefined, port: 4001 },
        ])
    })

    it('MobaXterm session export', () => {
        const text = [
            '[Bookmarks]',
            'SubRep=',
            'ImgNum=42',
            'web01=#109#0%10.0.0.5%22%admin%%-1%-1%%%22%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%1%-1#0# #-1',
            '[Bookmarks_1]',
            raw`SubRep=Servers\Windows`,
            'ImgNum=41',
            'dc01=#91#4%10.0.0.10%3389%Administrator%0%-1%-1%-1%-1%0%0%-1%%%%%0%0%%-1%%-1%-1%0%-1%0%-1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%0%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%1%-1#0# #-1',
            'console=#131#8%COM3  (USB Serial Port (COM3))%115200%3%0%0%1%2%0%0%0#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%1%-1#0# #-1',
            'files=#130#6%ftp.example.com%21%anonymous%%0#MobaFont%10#0# #-1',
            'web__DIEZE__2=#109#0%10.0.0.6%2222%%#MobaFont%10#0# #-1',
            '[Misc]',
            'x=#109#0%nope%22%root',
        ].join('\r\n')
        const result = importMobaXterm(text)
        assert.deepEqual(result.sessions, [
            { name: 'web01', folder: [], type: 'ssh', host: '10.0.0.5', port: 22, user: 'admin' },
            { name: 'dc01', folder: ['Servers', 'Windows'], type: 'rdp', host: '10.0.0.10', port: 3389, user: 'Administrator' },
            { name: 'console', folder: ['Servers', 'Windows'], type: 'serial', serialPort: 'COM3', baudRate: 115200 },
            { name: 'web#2', folder: ['Servers', 'Windows'], type: 'ssh', host: '10.0.0.6', port: 2222, user: undefined },
        ])
        assert.deepEqual(result.skipped, [{ name: 'files', reason: 'FTP sessions are not supported' }])
    })

    it('PuTTY sessions from the registry', () => {
        const text = [
            raw`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings`,
            '    HostName    REG_SZ    ',
            '    Protocol    REG_SZ    ssh',
            '',
            raw`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\my%20router`,
            '    HostName    REG_SZ    admin@192.168.1.1',
            '    PortNumber    REG_DWORD    0x16',
            '    Protocol    REG_SZ    ssh',
            raw`    PublicKeyFile    REG_SZ    C:\keys\router.ppk`,
            '',
            raw`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\usb-console`,
            '    Protocol    REG_SZ    serial',
            '    SerialLine    REG_SZ    COM4',
            '    SerialSpeed    REG_DWORD    0x2580',
            '',
            raw`HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\old`,
            '    HostName    REG_SZ    old.example.com',
            '    Protocol    REG_SZ    rlogin',
        ].join('\r\n')
        const result = importPuttyRegistry(text)
        assert.deepEqual(result.sessions, [
            { name: 'my router', folder: [], type: 'ssh', host: '192.168.1.1', user: 'admin', port: 22, keyFile: raw`C:\keys\router.ppk` },
            { name: 'usb-console', folder: [], type: 'serial', serialPort: 'COM4', baudRate: 9600 },
        ])
        assert.deepEqual(result.skipped, [{ name: 'old', reason: 'rlogin sessions are not supported' }])
    })

    it('WinSCP from WinSCP.ini and the registry', () => {
        const ini = importWinScpIni([
            raw`[Sessions\Web%20Servers/web01]`,
            'HostName=web01.example.com',
            'UserName=deploy',
            'PortNumber=2222',
            'FSProtocol=2',
            '',
            raw`[Sessions\ftp]`,
            'HostName=ftp.example.com',
            'FSProtocol=5',
            '[Configuration\\Interface]',
            'Foo=1',
        ].join('\n'))
        assert.deepEqual(ini.sessions, [{ name: 'web01', folder: ['Web Servers'], type: 'ssh', host: 'web01.example.com', port: 2222, user: 'deploy', keyFile: undefined }])
        assert.deepEqual(ini.skipped, [{ name: 'ftp', reason: 'FTP sessions are not supported' }])

        const reg = importWinScpRegistry([
            raw`HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\Lab/box`,
            '    HostName    REG_SZ    10.1.2.3',
            '    PortNumber    REG_DWORD    0x8ae',
            '    UserName    REG_SZ    root',
        ].join('\r\n'))
        assert.deepEqual(reg.sessions, [{ name: 'box', folder: ['Lab'], type: 'ssh', host: '10.1.2.3', port: 2222, user: 'root', keyFile: undefined }])
    })

    it('Windows Terminal SSH profiles', () => {
        const json = `{
            // user settings
            "profiles": {
                "list": [
                    { "name": "PowerShell", "commandline": "pwsh.exe" },
                    { "name": "Jump box", "commandline": "ssh -p 2200 -i \\"C:\\\\keys\\\\id ed\\" ops@jump.example.com", },
                    /* a url-style destination */
                    { "name": "URL", "commandline": "C:\\\\Windows\\\\System32\\\\OpenSSH\\\\ssh.exe ssh://root@10.1.1.1:2201" },
                ],
            },
        }`
        const result = importWindowsTerminal(json)
        assert.deepEqual(result.sessions, [
            { name: 'Jump box', folder: [], type: 'ssh', host: 'jump.example.com', user: 'ops', port: 2200, keyFile: raw`C:\keys\id ed`, jumpHost: undefined },
            { name: 'URL', folder: [], type: 'ssh', host: '10.1.1.1', user: 'root', port: 2201, keyFile: undefined, jumpHost: undefined },
        ])
        assert.equal(JSON.parse(stripJsonComments('{"a": "// not a comment", /* x */ "b": [1,],}')).a, '// not a comment')
        assert.deepEqual(parseSshCommand('ssh -J bastion -l admin -oStrictHostKeyChecking=no db01'), { host: 'db01', user: 'admin', port: undefined, keyFile: undefined, jumpHost: 'bastion' })
    })

    it('CSV with aliases, quotes and semicolons', () => {
        const result = importCsv([
            'Name;Host;Port;User;Protocol;Folder',
            '"core, sw";10.0.0.1;22;admin;ssh;Network/Core',
            'console;COM5;115200;;serial;',
            'web;web.example.com;;;telnet;',
            'bad;x;;;ftp;',
        ].join('\r\n'))
        assert.deepEqual(result.sessions, [
            { name: 'core, sw', folder: ['Network', 'Core'], type: 'ssh', host: '10.0.0.1', port: 22, user: 'admin', keyFile: undefined },
            { name: 'console', folder: [], type: 'serial', serialPort: 'COM5', baudRate: 115200 },
            { name: 'web', folder: [], type: 'telnet', host: 'web.example.com', port: 23, user: undefined, keyFile: undefined },
        ])
        assert.deepEqual(result.skipped, [{ name: 'bad', reason: 'ftp sessions are not supported' }])
        assert.throws(() => importCsv('name,address2\nx,y'), /host/)
    })

    it('detects duplicates by type, host, port and user', () => {
        assert.equal(sessionKey({ type: 'ssh', host: 'A.example', port: 22, user: 'Root' }), sessionKey({ type: 'ssh', host: 'a.example', port: 22, user: 'root' }))
        assert.notEqual(sessionKey({ type: 'ssh', host: 'a', port: 22 }), sessionKey({ type: 'ssh', host: 'a', port: 2222 }))
    })
})
