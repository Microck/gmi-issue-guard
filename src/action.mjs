import { appendFile, readFile } from 'node:fs/promises'
import { check } from './decision.mjs'
import { contextFor, github, minimize } from './github.mjs'

const input = name => process.env[`INPUT_${name.toUpperCase()}`]?.trim() || undefined

function flag(name, fallback) {
  const value = input(name)
  if (!value) return fallback
  if (value !== 'true' && value !== 'false') throw new Error(`Expected true or false for ${name}`)
  return value === 'true'
}

function skip(reason) {
  console.log(`Skipping: ${reason}`)
  return { verdict: 'skip' }
}

async function guard(event, name) {
  const comment = name === 'issue_comment'
  const supported = comment ? ['created', 'edited'] : ['opened', 'edited']
  if ((!comment && name !== 'issues') || !supported.includes(event.action)) return skip('unsupported event')

  const token = input('github-token') || process.env.GITHUB_TOKEN
  if (!token) throw new Error('Missing GitHub token')
  const endpoints = { api: process.env.GITHUB_API_URL, graphql: process.env.GITHUB_GRAPHQL_URL }
  const request = github({ ...endpoints, token })
  const repository = event.repository.full_name
  const repo = `/repos/${repository}`
  const issue = `${repo}/issues/${event.issue.number}`
  const path = comment ? `${repo}/issues/comments/${event.comment.id}` : issue
  const read = () => request(path, { allowMissing: true })
  const subject = await read()
  if (!subject) return skip('already removed')
  if (!subject.body?.trim()) return skip('empty body')
  const { login, type } = subject.user
  if (type === 'Bot' && flag('skip-bots', true)) return skip('bot')
  const username = encodeURIComponent(login)
  const { permission } = await request(`${repo}/collaborators/${username}/permission`)
  if (['admin', 'maintain', 'write'].includes(permission)) return skip('maintainer')
  if (!['none', 'read', 'triage'].includes(permission)) throw new Error('Unknown GitHub permission')

  const dryRun = flag('dry-run', true)
  const context = contextFor(repository, comment ? event.issue.title : subject.title, subject)
  const decision = await check(context, {
    key: input('gmi-api-key') || process.env.GMI_API_KEY,
    baseUrl: input('gmi-base-url') || process.env.GMI_BASE_URL,
    model: input('model'),
    triage: flag('triage', false),
    minimizeThreshold: Number(input('minimize-threshold') ?? 0.65),
    deleteThreshold: Number(input('delete-threshold') ?? 0.92),
  })
  console.log(JSON.stringify({ dryRun, advisory: !comment, ...decision }))
  if (!comment || dryRun || decision.verdict === 'allow') return decision

  // The model call may take seconds. Never apply its verdict to a newer revision.
  const current = await read()
  if (!current || current.updated_at !== subject.updated_at || current.body !== subject.body) {
    return skip('comment changed or disappeared during classification')
  }
  if (decision.verdict === 'minimize') {
    await minimize(request, current.node_id)
    const label = input('review-label')
    if (label) await request(`${issue}/labels`, { method: 'POST', body: { labels: [label] } })
  } else {
    const deleted = await request(path, { method: 'DELETE', allowMissing: true })
    if (!deleted) return skip('already removed')
    const body = [
      '> [!CAUTION]',
      `> A comment was removed for suspected **${decision.threatType.replaceAll('_', ' ')}**.`,
      '> Email notifications may still contain the original comment. Do not follow its links, run its commands, open downloads, or share credentials.',
    ].join('\n')
    await request(`${issue}/comments`, { method: 'POST', body: { body } })
    const blockToken = input('block-token')
    if (blockToken && type === 'User') {
      const block = github({ ...endpoints, token: blockToken })
      await block(`/user/blocks/${username}`, { method: 'PUT' })
    }
  }
  return decision
}

async function main() {
  const event = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8'))
  const decision = await guard(event, process.env.GITHUB_EVENT_NAME)
  const outputs = {
    verdict: decision.verdict,
    'threat-type': decision.threatType,
    'is-malicious': decision.isMalicious,
    severity: decision.severity,
    'triage-label': decision.triageLabel,
  }
  if (process.env.GITHUB_OUTPUT) {
    const lines = Object.entries(outputs).filter(([, value]) => value !== undefined)
    await appendFile(process.env.GITHUB_OUTPUT, lines.map(([key, value]) => `${key}=${value}\n`).join(''))
  }
}

main().catch(error => {
  console.error(error.message)
  process.exitCode = 1
})
