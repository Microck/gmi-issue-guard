export function github({ token, api = 'https://api.github.com', graphql = 'https://api.github.com/graphql' }) {
  if (token && /[^!-~]/.test(token)) throw new Error('Invalid GitHub token format')
  return async function request(path, { method = 'GET', body, allowMissing = false } = {}) {
    const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'gmi-issue-guard' }
    if (token) headers.Authorization = `Bearer ${token}`
    if (body) headers['Content-Type'] = 'application/json'
    const response = await fetch(path === '/graphql' ? graphql : api + path, {
      method, headers, body: JSON.stringify(body),
      redirect: 'error', signal: AbortSignal.timeout(15_000),
    })
    if (allowMissing && response.status === 404) return null
    if (!response.ok) throw new Error(`GitHub ${method} ${path} HTTP ${response.status}`)
    if (response.status === 204) return true
    return response.json().catch(() => { throw new Error('Invalid GitHub JSON') })
  }
}

export function contextFor(repository, title, subject) {
  return {
    repository, title,
    author: subject.user.login,
    association: subject.author_association,
    body: subject.body,
  }
}

export async function publicComment(url, request) {
  const match = /^https:\/\/github\.com\/([\w-]+\/[\w.-]+)\/issues\/(\d+)#issuecomment-(\d+)$/.exec(url)
  if (!match) throw new Error('Expected https://github.com/owner/repo/issues/1#issuecomment-123')
  const [, repository, number, id] = match
  const path = `/repos/${repository}/issues`
  const comment = await request(`${path}/comments/${id}`)
  if (!comment.issue_url.endsWith(`${path}/${number}`)) throw new Error('Comment belongs to another issue')
  const issue = await request(`${path}/${number}`)
  return contextFor(repository, issue.title, comment)
}

export async function minimize(request, nodeId) {
  const response = await request('/graphql', {
    method: 'POST',
    body: {
      query: `mutation HideComment($id: ID!) {
        minimizeComment(input: {subjectId: $id, classifier: SPAM}) {
          minimizedComment { isMinimized }
        }
      }`,
      variables: { id: nodeId },
    },
  })
  if (response.errors?.length || !response.data?.minimizeComment?.minimizedComment?.isMinimized) {
    throw new Error('GitHub did not confirm minimizeComment')
  }
}
