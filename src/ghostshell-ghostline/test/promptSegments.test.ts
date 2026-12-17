import { test } from 'node:test'
import assert from 'node:assert/strict'
import { enabledSegments, segmentOrder } from '../src/engine/promptSegments.ts'
test('prompt order admits only known providers and always includes identity and failure', () => {
    assert.deepEqual(segmentOrder('path,git,path,$HOME;echo,shell'), ['path','git','shell','kube','venv','duration','failure'])
    assert.deepEqual(enabledSegments({ order: 'duration,kube,shell', gitStatus: false }), ['duration','shell','path','failure'])
    assert.deepEqual(enabledSegments({ order: [], venv: true, kube: true, duration: false }), ['shell','path','git','kube','venv','failure'])
})
