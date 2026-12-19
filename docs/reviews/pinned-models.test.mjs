import assert from 'node:assert/strict'
import test from 'node:test'
import register from './pinned-models.js'

test('Quince registers two distinct reviewers without hooks or shell access', () => {
  const modes = []
  register({
    createAgent: definition => ({ definition }),
    registerAgentMode: mode => modes.push(mode),
  })
  assert.deepEqual(modes.map(mode => mode.key), ['quince', 'quince-escalate'])
  for (const { key, agent } of modes) {
    assert.equal(agent.extends, 'medium')
    assert.match(agent.model, /\S/)
    assert.equal(agent.oracle.model, agent.model)
    assert.equal(agent.display.label, key)
  }
  assert.notEqual(modes[0].agent.model, modes[1].agent.model)
})
