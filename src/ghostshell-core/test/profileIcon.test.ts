import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { profileIconClass, profileIconImage } from '../src/profileIcon'

test('legacy SVG always becomes image data and cannot leave the src attribute', () => {
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" onload="document.title=1"><image href="https://invalid.test/p"/></svg>'
    const image = profileIconImage(svg)!
    assert.ok(image.startsWith('data:image/svg+xml;charset=utf-8,'))
    assert.ok(!image.includes('<') && !image.includes('"'))
    assert.equal(decodeURIComponent(image.slice(image.indexOf(',') + 1)), svg)
    assert.equal(profileIconImage('<img src=x onerror=alert(1)>'), null)
    assert.equal(profileIconImage('https://invalid.test/icon.png'), null)
    assert.equal(profileIconImage('<svg><!ENTITY a SYSTEM "file:///fake"></svg>'), null)
    assert.equal(profileIconClass('fas fa-network-wired'), 'fas fa-network-wired')
    assert.equal(profileIconClass('fas fa-server malware-feature'), 'fas fa-terminal')
})
