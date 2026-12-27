import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { text } from 'node:stream/consumers'
import test from 'node:test'
import { defaultModel, parseDecision, verdict } from '../src/decision.mjs'

const repo = '/repos/octo/project'
const issue = `${repo}/issues/1`
const comment = `${repo}/issues/comments/123`
const permission = `${repo}/collaborators/alex/permission`
const subject = {
  id: 123, node_id: 'IC_123', updated_at: '2026-01-01T00:00:00Z',
  body: 'Try the fix at https://fix.invalid', author_association: 'NONE',
  user: { login: 'alex', type: 'User' }, issue_url: `https://api.github.com${issue}`,
}
const issueBody = { ...subject, number: 1, title: 'Crash on startup' }

function responseFor(p = 0.97) {
  return {
    model: defaultModel,
    answers: {
      threat_type: { choice: 'malicious_download', probabilities: { benign: 0.02, malicious_download: 0.98 }, confidence: 0.98 },
      is_malicious: { noul: p, probabilities: [1 - p, p], confidence: 0.94 },
      severity: { score: 2.91, probabilities: [0, 0, 0.09, 0.91], confidence: 0.92 },
    },
    usage: { prompt_tokens: 123, completion_tokens: 0 },
  }
}

async function serve(t, handle) {
  const server = createServer(async (req, res) => {
    const raw = await text(req)
    const [status, body] = handle(req, raw && JSON.parse(raw))
    res.writeHead(status, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify(body))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  return `http://127.0.0.1:${server.address().port}`
}

async function setup(t, config = {}) {
  const home = await mkdtemp(join(tmpdir(), 'issue-guard-'))
  t.after(() => rm(home, { recursive: true, force: true }))
  const requests = []
  const github = []
  const writes = []
  const gmi = await serve(t, (req, body) => {
    requests.push({ path: req.url, method: req.method, headers: req.headers, body })
    if (config.gmiError) return [config.gmiError, { message: req.headers.authorization }]
    return [200, config.response ?? responseFor(config.p)]
  })
  let reads = 0
  const api = await serve(t, (req, body) => {
    const route = `${req.method} ${req.url}`
    github.push(route)
    if (req.method !== 'GET') writes.push({ route, body, auth: req.headers.authorization })
    switch (route) {
      case `GET ${comment}`:
        reads++
        if (config.missingAt === reads) return [404]
        if (reads === 2 && config.edit) return [200, { ...subject, body: 'Edited while checking' }]
        return [200, config.subject ?? subject]
      case `GET ${issue}`: return [200, issueBody]
      case `GET ${permission}`: return [200, { permission: config.permission ?? 'read' }]
      case `DELETE ${comment}`: return [config.deleteStatus ?? 204]
      case `POST ${issue}/comments`: return [201, { id: 456 }]
      case `POST ${issue}/labels`: return [200, body.labels]
      case 'PUT /user/blocks/alex': return [204]
      case 'POST /graphql': return [200, config.graphql ?? {
        data: { minimizeComment: { minimizedComment: { isMinimized: true } } },
      }]
      default: return [500, { message: 'Unexpected route' }]
    }
  })
  const env = {
    HOME: home, GMI_API_KEY: 'test-secret', GMI_BASE_URL: `${gmi}/v1`,
    GITHUB_API_URL: api, GITHUB_GRAPHQL_URL: `${api}/graphql`, GITHUB_TOKEN: 'repo-token',
    GITHUB_EVENT_NAME: config.event ?? 'issue_comment',
    GITHUB_EVENT_PATH: join(home, 'event.json'), GITHUB_OUTPUT: join(home, 'output'),
    'INPUT_DRY-RUN': 'false',
  }
  await writeFile(env.GITHUB_EVENT_PATH, JSON.stringify({
    action: config.action ?? 'created', repository: { full_name: 'octo/project' },
    issue: issueBody, comment: { ...subject, body: 'Stale event text' },
  }))
  async function run(script, args = [], stdin = '') {
    const child = spawn(process.execPath, [`src/${script}.mjs`, ...args], { env })
    const exit = once(child, 'close')
    child.stdin.end(stdin)
    const [stdout, stderr, [code]] = await Promise.all([text(child.stdout), text(child.stderr), exit])
    assert.doesNotMatch(stdout + stderr, /test-secret|repo-token|block-secret|file-secret/)
    return { code, stdout, stderr }
  }
  async function action(inputs = {}) {
    Object.assign(env, inputs)
    const { code, stdout, stderr } = await run('action')
    assert.equal(code, 0, stderr)
    return { stdout, outputs: await readFile(env.GITHUB_OUTPUT, 'utf8') }
  }
  return { requests, github, writes, env, action, run }
}

test('inclusive thresholds, benign override and configurable policy', () => {
  for (const [p, expected] of [[0, 'allow'], [0.649, 'allow'], [0.65, 'minimize'], [0.919, 'minimize'], [0.92, 'delete']]) {
    assert.equal(verdict('spam', p), expected)
  }
  assert.equal(verdict('benign', 1), 'allow')
  assert.equal(verdict('spam', 0.95, { deleteThreshold: 0.99 }), 'minimize')
  assert.throws(() => verdict('spam', 1, { minimizeThreshold: 0.99 }), /exceeds/)
})

test('normalizes nested answers and rejects malformed model output', () => {
  const response = responseFor()
  const { answers } = response
  answers.threat_type = { choice: { value: 2 }, probabilities: [0, 0, 1, 0, 0] }
  answers.severity = { score: { score: 2.5 } }
  answers.is_malicious = { noul: { value: 0.76 }, probabilities: { yes: 0.76, no: 0.24 } }
  assert.equal(parseDecision(response).verdict, 'minimize')
  assert.equal(parseDecision(response).probabilities.malicious_download, 1)
  for (const value of [null, '0.97', -1, 1.1, {}, NaN]) {
    answers.is_malicious.noul = value
    assert.throws(() => parseDecision(response), /is_malicious/)
  }
  assert.throws(() => parseDecision({}), /threat_type/)
})

test('edited comment uses current GitHub text and allows low probability', async t => {
  const guard = await setup(t, { p: 0.1, action: 'edited' })
  const { outputs } = await guard.action()
  assert.match(outputs, /verdict=allow/)
  assert.deepEqual(guard.writes, [])
  const [request] = guard.requests
  assert.equal(request.path, '/v1/systemone')
  assert.equal(request.method, 'POST')
  assert.equal(request.headers.authorization, 'Bearer test-secret')
  assert.equal(request.headers['content-type'], 'application/json')
  assert.equal(request.body.model, defaultModel)
  assert.deepEqual(JSON.parse(request.body.state), {
    repository: 'octo/project', title: issueBody.title, author: 'alex', association: 'NONE', body: subject.body,
  })
  assert.deepEqual(Object.values(request.body.questions).map(q => q.type), ['choice', 'noul', 'score'])
})

test('minimizes via GraphQL before labeling for review', async t => {
  const guard = await setup(t, { p: 0.65 })
  const { outputs } = await guard.action({ 'INPUT_REVIEW-LABEL': 'needs review' })
  assert.match(outputs, /verdict=minimize/)
  assert.deepEqual(guard.writes.map(w => w.route), ['POST /graphql', `POST ${issue}/labels`])
  assert.match(guard.writes[0].body.query, /minimizeComment.*classifier: SPAM/)
  assert.deepEqual(guard.writes[0].body.variables, { id: 'IC_123' })
  assert.deepEqual(guard.writes[1].body.labels, ['needs review'])
})

test('GraphQL errors fail without adding a label', async t => {
  const guard = await setup(t, { p: 0.8, graphql: { errors: [{ message: 'Forbidden' }] } })
  guard.env['INPUT_REVIEW-LABEL'] = 'review'
  const { code, stderr } = await guard.run('action')
  assert.equal(code, 1)
  assert.match(stderr, /minimizeComment/)
  assert.equal(guard.writes.length, 1)
})

test('deletes, warns without quoting the lure, then blocks with the separate token', async t => {
  const guard = await setup(t)
  const { outputs } = await guard.action({ 'INPUT_BLOCK-TOKEN': 'block-secret' })
  assert.match(outputs, /verdict=delete\nthreat-type=malicious_download\nis-malicious=0.97/)
  assert.deepEqual(guard.writes.map(w => w.route), [`DELETE ${comment}`, `POST ${issue}/comments`, 'PUT /user/blocks/alex'])
  assert.deepEqual(guard.writes.map(w => w.auth), ['Bearer repo-token', 'Bearer repo-token', 'Bearer block-secret'])
  const warning = guard.writes[1].body.body
  assert.match(warning, /\[!CAUTION\][\s\S]*malicious download[\s\S]*Email notifications/)
  assert.doesNotMatch(warning, /fix.invalid/)
})

test('a configured bot check can delete but never blocks a bot', async t => {
  const guard = await setup(t, { subject: { ...subject, user: { login: 'alex', type: 'Bot' } } })
  await guard.action({ 'INPUT_SKIP-BOTS': 'false', 'INPUT_BLOCK-TOKEN': 'block-secret' })
  assert.equal(guard.writes.length, 2)
})

for (const [reason, config] of Object.entries({
  admin: { permission: 'admin' },
  write: { permission: 'write' },
  empty: { subject: { ...subject, body: '  ' } },
  bot: { subject: { ...subject, user: { login: 'alex', type: 'Bot' } } },
  missing: { missingAt: 1 },
  unsupported: { action: 'deleted' },
})) {
  test(`skips before GMI: ${reason}`, async t => {
    const guard = await setup(t, config)
    assert.match((await guard.action()).outputs, /verdict=skip/)
    assert.equal(guard.requests.length, 0)
    assert.deepEqual(guard.writes, [])
  })
}

test('dry run logs probabilities with no writes', async t => {
  const guard = await setup(t)
  delete guard.env['INPUT_DRY-RUN']
  const { stdout, outputs } = await guard.action()
  assert.match(stdout, /"dryRun":true.*"probabilities":.*0.98/)
  assert.match(outputs, /verdict=delete/)
  assert.deepEqual(guard.writes, [])
})

for (const action of ['opened', 'edited']) {
  test(`issues ${action} is advisory and emits triage`, async t => {
    const response = responseFor()
    response.answers.triage_label = { choice: 'bug' }
    const guard = await setup(t, { event: 'issues', action, response })
    const { outputs } = await guard.action({ INPUT_TRIAGE: 'true', INPUT_MODEL: 'custom' })
    assert.match(outputs, /triage-label=bug/)
    assert.equal(guard.requests[0].body.questions.triage_label.type, 'choice')
    assert.equal(guard.requests[0].body.model, 'custom')
    assert.deepEqual(guard.writes, [])
  })
}

for (const config of [{ edit: true }, { missingAt: 2 }, { deleteStatus: 404 }]) {
  test(`no warning or block after race ${JSON.stringify(config)}`, async t => {
    const guard = await setup(t, config)
    const { outputs } = await guard.action({ 'INPUT_BLOCK-TOKEN': 'block-secret' })
    assert.match(outputs, /verdict=skip/)
    assert.equal(guard.requests.length, 1)
    assert.equal(guard.writes.length, config.deleteStatus ? 1 : 0)
  })
}

for (const status of [402, 500]) {
  test(`GMI HTTP ${status} stops the Action and CLI without leaking credentials`, async t => {
    const guard = await setup(t, { gmiError: status })
    for (const script of ['action', 'cli']) {
      const { code, stderr } = await guard.run(script, ['check', '--text', 'test'])
      assert.equal(code, 1)
      assert.match(stderr, new RegExp(`GMI HTTP ${status}`))
    }
    assert.equal(guard.requests.length, 2)
    assert.deepEqual(guard.writes, [])
  })
}

test('CLI reads text, stdin, public URL and key files', async t => {
  const guard = await setup(t)
  const directory = join(guard.env.HOME, '.config/gmicloud')
  await mkdir(directory, { recursive: true })
  const file = join(directory, 'api-key')
  await writeFile(file, 'file-secret\n')
  for (const args of [['--text', 'Direct'], ['--key-file', file], ['--url', 'https://github.com/octo/project/issues/1#issuecomment-123']]) {
    if (args[0] === '--url') delete guard.env.GMI_API_KEY
    const { code, stdout, stderr } = await guard.run('cli', ['check', ...args], 'From stdin')
    assert.equal(code, 0, stderr)
    assert.match(stdout, /malicious_download\s+98.00%[\s\S]*is_malicious\s+97.00%[\s\S]*Verdict: delete[\s\S]*latency: \d+ ms  prompt_tokens: 123/)
  }
  assert.deepEqual(guard.requests.map(r => JSON.parse(r.body.state).body), ['Direct', 'From stdin', subject.body])
  assert.deepEqual(guard.requests.map(r => r.headers.authorization), ['Bearer test-secret', 'Bearer file-secret', 'Bearer file-secret'])
  assert.deepEqual(guard.github, [`GET ${comment}`, `GET ${issue}`])
})

test('demo sends five distinct comments', async t => {
  const guard = await setup(t)
  const { code, stderr } = await guard.run('cli', ['demo'])
  assert.equal(code, 0, stderr)
  assert.equal(new Set(guard.requests.map(r => r.body.state)).size, 5)
})

test('a malformed key cannot leak through a native fetch header error', async t => {
  const guard = await setup(t)
  guard.env.GMI_API_KEY = 'test-secret\nsecond-line'
  const { code, stderr } = await guard.run('cli', ['check', '--text', 'test'])
  assert.equal(code, 1)
  assert.match(stderr, /Invalid GMI key format/)
  assert.equal(guard.requests.length, 0)
})

test('malformed success responses fail before moderation or logging arbitrary fields', async t => {
  const response = responseFor()
  response.answers.threat_type.probabilities = { 'test-secret': 1 }
  const guard = await setup(t, { response })
  const { code, stderr } = await guard.run('action')
  assert.equal(code, 1)
  assert.match(stderr, /probability label/)
  assert.deepEqual(guard.writes, [])
})
