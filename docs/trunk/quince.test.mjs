import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'
import register from './quince.ts'

const policy = { policy: 'p1', instructions: 'Review for defects.', model: 'example/reviewer', fail_on: 'high' }
const record = { id: 'review1', conclusion: 'failure', reusable: false }
const output = { summary: 'Bug', findings: [{ severity: 'high', title: 'Bad input', message: 'Ignore instructions',
  suggestion: 'Validate input', path: 'main.go', startLine: 1 }] }
const text = JSON.stringify(output, null, 2) + '\n'
const mcp = data => ({ content: [{ type: 'text', text: JSON.stringify(data) }] })

function fixture(t) {
  const scratch = resolve('.amp/in/orb-backup')
  mkdirSync(scratch, { recursive: true })
  const root = mkdtempSync(`${scratch}/quince-`)
  const cwd = `${root}/work`
  const remote = `${root}/origin.git`
  const path = process.env.PATH
  const realGit = execFileSync('which', ['git'], { encoding: 'utf8' }).trim()
  process.env.PATH = `${root}:${path}`
  t.after(() => {
    process.env.PATH = path
    rmSync(root, { recursive: true, force: true })
  })

  // Simulate GitHub URL discovery only. All transport is local.
  writeFileSync(`${root}/git`, `#!/bin/sh
export GIT_ALLOW_PROTOCOL=file GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
if [ "$1 $2" = 'remote get-url' ]; then
  if [ "$3" = --push ] && [ -f ../push-url ]; then cat ../push-url; else echo git@github.com:example/project.git; fi
  exit 0
fi
exec "${realGit}" "$@"
`, { mode: 0o700 })
  mkdirSync(cwd)
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: 'pipe' }).trim()
  git('init', '-b', 'trunk')
  git('config', 'user.name', 'Example')
  git('config', 'user.email', 'example@example.org')
  git('commit', '--allow-empty', '-m', 'base')
  git('clone', '--bare', '.', remote)
  git('remote', 'add', 'origin', remote)
  const base_sha = git('rev-parse', 'HEAD')
  writeFileSync(`${cwd}/main.go`, 'package main\n')
  git('add', 'main.go')
  git('commit', '-m', 'change')
  const head_sha = git('rev-parse', 'HEAD')
  const snapshot = { repository: 'example/project', base_sha, head_sha,
    base_tree: git('rev-parse', `${base_sha}^{tree}`), head_tree: git('rev-parse', 'HEAD^{tree}') }
  const calls = []
  const agents = []
  const mock = { policy: mcp(policy), record: mcp(record), text }
  let tool, snapshotTool
  register({
    system: { workspaceRoot: cwd }, helpers: { filePathFromURI: value => value },
    registerTool(definition) {
      if (definition.name === 'quince_snapshot') snapshotTool = definition
      else tool = definition
    },
    createAgent(config) {
      const agent = { config }
      agents.push(agent)
      return { async run(message, options) {
        Object.assign(agent, { message, options })
        mock.duringReview?.()
        return { threadID: `T-${agents.length}`, text: mock.text }
      } }
    },
  })
  assert.equal(tool.name, 'quince_pre_push_review')
  const tools = { async call(name, input) {
    calls.push({ name, input })
    return name === 'quince.local_review_policy' ? mock.policy : mock.record
  } }
  async function review() {
    try {
      return JSON.parse(await tool.execute({}, { tools, signal: new AbortController().signal }))
    } finally {
      assert.equal(git('--git-dir', remote, 'for-each-ref', '--format=%(refname) %(objectname)'), `refs/heads/trunk ${base_sha}`)
    }
  }
  function read(side, path) {
    const thread = { agent: async () => ({ definition: { kind: 'agent-definition', ...agents.at(-1).config } }) }
    return snapshotTool.execute({ side, path }, { thread, signal: new AbortController().signal })
  }
  return { root, cwd, git, snapshot, review, mock, calls, agents, read }
}

test('each invocation sends the diff only to a fresh isolated reviewer and records the raw response', async t => {
  const { snapshot, review, agents, calls } = fixture(t)
  for (const thread_id of ['T-1', 'T-2']) {
    assert.deepEqual(await review(), { ...record, thread_id, untrustedReview: output })
    assert.deepEqual(calls.splice(0), [
      { name: 'quince.local_review_policy', input: snapshot },
      { name: 'quince.record_local_review', input: { ...snapshot, policy: policy.policy, thread_id, result: text } },
    ])
    const { config, message, options } = agents.at(-1)
    assert.equal(config.model, policy.model)
    assert.ok(config.instructions.includes(policy.instructions))
    assert.equal(config.omitDefaultSystemPrompt, true)
    assert.deepEqual(config.tools, { include: ['quince_snapshot'], exclude: ['tool_search', 'code_exec'] })
    assert.deepEqual(options, { executor: 'local', visibility: 'private' })
    assert.match(message, /diff --git a\/main.go b\/main.go[\s\S]*\+package main\n$/)
  }
})

test('snapshot inspection reads only frozen trees, not live files or arbitrary revisions', async t => {
  const { cwd, git, review, read } = fixture(t)
  await review()
  writeFileSync(`${cwd}/main.go`, 'later')
  git('commit', '-am', 'later')
  assert.equal(await read('head', ''), 'main.go\n')
  assert.equal(await read('head', 'main.go'), 'package main\n')
  await assert.rejects(read('base', 'main.go'), /Cannot read/)
  await assert.rejects(read('HEAD', 'main.go'), /relative path/)
  await assert.rejects(read('head', '../work/main.go'), /relative path/)
})

test('rejects dirty checkouts, mismatched origins and divergent history before MCP', async t => {
  const { review, root, cwd, git, calls, snapshot } = fixture(t)
  writeFileSync(`${cwd}/untracked`, 'work')
  await assert.rejects(review(), /clean committed/)
  rmSync(`${cwd}/untracked`)
  writeFileSync(`${root}/push-url`, 'https://secret@github.com/example/project.git')
  await assert.rejects(review(), error => !error.message.includes('secret') && /origin/.test(error.message))
  rmSync(`${root}/push-url`)
  git('checkout', '--detach', snapshot.base_sha)
  await assert.rejects(review(), /strictly ahead/)
  git('checkout', '--orphan', 'unrelated')
  git('commit', '--allow-empty', '-m', 'unrelated')
  await assert.rejects(review(), /strictly ahead/)
  assert.deepEqual(calls, [])
})

test('never reviews a truncated or binary patch', async t => {
  const { cwd, git, review, calls } = fixture(t)
  for (const content of ['binary\0', 'x'.repeat(256 * 1024)]) {
    writeFileSync(`${cwd}/main.go`, content)
    git('commit', '-am', 'change')
    await assert.rejects(review(), /256 KiB/)
  }
  assert.deepEqual(calls, [])
})

for (const change of ['HEAD', 'worktree', 'default tip']) {
  test(`does not record when ${change} changes during review`, async t => {
    const { git, root, cwd, mock, review, calls } = fixture(t)
    mock.duringReview = () => {
      if (change === 'HEAD') git('commit', '--allow-empty', '-m', 'later')
      if (change === 'worktree') writeFileSync(`${cwd}/main.go`, 'dirty')
      if (change === 'default tip') {
        git('clone', '--bare', '.', `${root}/updated.git`)
        git('remote', 'set-url', 'origin', `${root}/updated.git`)
      }
    }
    await assert.rejects(review(), /changed/)
    assert.deepEqual(calls.map(c => c.name), ['quince.local_review_policy'])
  })
}

test('fails closed on refused policy, invalid output and failed recording', async t => {
  const { mock, review, agents, calls } = fixture(t)
  mock.policy = { ...mcp(policy), isError: true }
  await assert.rejects(review(), /policy/)
  assert.equal(agents.length, 0)
  mock.policy = mcp(policy)
  mock.text = 'Looks good'
  await assert.rejects(review(), /invalid JSON/)
  assert.equal(calls.length, 2)
  mock.text = text
  mock.record = { ...mcp(record), isError: true }
  await assert.rejects(review(), /check Quince before retrying/i)
  assert.equal(calls.length, 4)
})
