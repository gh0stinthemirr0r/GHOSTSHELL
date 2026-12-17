/* eslint-disable @typescript-eslint/explicit-module-boundary-types */
/* eslint-disable @typescript-eslint/no-empty-function */
/* eslint-disable @typescript-eslint/no-extraneous-class */

import './polyfills.buffer'
import { Duplex } from 'stream-browserify'

const GhostShell = window['GhostShell']

export class SocketProxy extends Duplex {
    socket: any

    constructor (...args: any[]) {
        super({
            allowHalfOpen: false,
        })
        this.socket = window['__connector__'].createSocket(...args)
        this.socket.connect$.subscribe(() => this['emit']('connect'))
        this.socket.data$.subscribe(data => this['emit']('data', Buffer.from(data)))
        this.socket.error$.subscribe(error => this['emit']('error', error))
    }

    connect (...args: any[]) {
        this.socket.connect(...args)
    }

    setNoDelay () { }

    setTimeout () { }

    _read (_size: number): void { }

    _write (chunk: Buffer, _encoding: string, callback: (error?: Error | null) => void): void {
        this.socket.write(chunk)
        callback()
    }

    _destroy (error: Error|null, callback: (error: Error|null) => void): void {
        this.socket.close(error)
        callback(error)
    }
}

GhostShell.registerMock('fs', {
    rmdirSync: () => null,
    realpathSync: () => null,
    readdir: () => null,
    stat: () => null,
    appendFile: () => null,
    constants: {},
})
GhostShell.registerMock('fs/promises', {})
GhostShell.registerMock('tls', {})
GhostShell.registerMock('module', {
    globalPaths: [],
    prototype: { require: window['require'] },
})

GhostShell.registerMock('http', {
    Agent: class {},
    request: {},
})
GhostShell.registerMock('https', {
    Agent: class {},
    request: {},
})
GhostShell.registerMock('querystring', {})
GhostShell.registerMock('tty', { isatty: () => false })
GhostShell.registerMock('child_process', {})
GhostShell.registerMock('readable-stream', {})
GhostShell.registerMock('os', {
    arch: () => 'web',
    platform: () => 'web',
    homedir: () => '/home',
    tmpdir: () => '/tmp',
    constants: {
        errno: {},
    },
})
GhostShell.registerModule('buffer', {
    Buffer: window['Buffer'],
})
GhostShell.registerModule('crypto', {
    ...require('crypto-browserify'),
    getHashes () {
        return ['sha1', 'sha224', 'sha256', 'sha384', 'sha512', 'md5', 'rmd160']
    },
    timingSafeEqual (a, b) {
        return a.equals(b)
    },
})
GhostShell.registerMock('dns', {})
GhostShell.registerMock('@luminati-io/socksv5', {})
GhostShell.registerMock('util', require('util/'))
GhostShell.registerMock('keytar', {
    getPassword: () => null,
})
GhostShell.registerMock('@serialport/bindings', {})
GhostShell.registerMock('@serialport/bindings-cpp', {})
GhostShell.registerMock('tmp', {})

GhostShell.registerModule('net', {
    Socket: SocketProxy,
})
GhostShell.registerModule('events', require('events'))
GhostShell.registerModule('path', require('path-browserify'))
GhostShell.registerModule('url', {
    ...require('url'),
    pathToFileURL: x => `file://${x}`,
})
GhostShell.registerModule('zlib', {
    ...require('browserify-zlib'),
    constants: require('browserify-zlib'),
})
GhostShell.registerModule('assert', Object.assign(
    require('assert'),
    {
        assertNotStrictEqual: () => true,
        notStrictEqual: () => true,
    },
))
GhostShell.registerModule('constants', require('constants-browserify'))
GhostShell.registerModule('stream', require('stream-browserify'))
GhostShell.registerModule('readline', {
    ...require('readline-browserify'),
    cursorTo: () => null,
    clearLine: stream => stream.write('\r'),
})

GhostShell.registerModule('@angular/core', require('@angular/core'))
GhostShell.registerModule('@angular/cdk', require('@angular/cdk'))
GhostShell.registerModule('@angular/cdk/clipboard', require('@angular/cdk/clipboard'))
GhostShell.registerModule('@angular/cdk/drag-drop', require('@angular/cdk/drag-drop'))
GhostShell.registerModule('@angular/compiler', require('@angular/compiler'))
GhostShell.registerModule('@angular/common', require('@angular/common'))
GhostShell.registerModule('@angular/forms', require('@angular/forms'))
GhostShell.registerModule('@angular/platform-browser', require('@angular/platform-browser'))
GhostShell.registerModule('@angular/platform-browser/animations', require('@angular/platform-browser/animations'))
GhostShell.registerModule('@angular/platform-browser-dynamic', require('@angular/platform-browser-dynamic'))
GhostShell.registerModule('@angular/animations', require('@angular/animations'))
GhostShell.registerModule('@angular/localize', require('@angular/localize'))
GhostShell.registerModule('@angular/localize/init', require('@angular/localize/init'))
GhostShell.registerModule('@ng-bootstrap/ng-bootstrap', require('@ng-bootstrap/ng-bootstrap'))
GhostShell.registerModule('ngx-toastr', require('ngx-toastr'))
GhostShell.registerModule('deepmerge', require('deepmerge'))
GhostShell.registerModule('rxjs', require('rxjs'))
GhostShell.registerModule('rxjs/operators', require('rxjs'))
GhostShell.registerModule('string_decoder', require('string_decoder'))
GhostShell.registerModule('js-yaml', require('js-yaml'))
GhostShell.registerModule('zone.js/dist/zone.js', require('zone.js'))
GhostShell.registerModule('zone.js', require('zone.js'))
GhostShell.registerModule('any-promise', require('any-promise'))

Object.assign(window, {
    __dirname: '__dirname',
    setImmediate: setTimeout as any,
})

process.addListener = () => null
