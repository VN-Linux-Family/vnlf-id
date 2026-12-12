import { afterEach, beforeEach, vi } from 'vitest'

// Every outbound request the Worker makes goes through here. Mail to Resend is kept in `sent`;
// tests add answers for other hosts with `outbound.answer(url-prefix, handler)`.
type Handler = (req: Request) => Response | Promise<Response>
export type Mail = { to: string; subject: string; text: string; html: string; from: string }

export const outbound = {
  sent: [] as Mail[],
  requests: [] as Request[],
  handlers: [] as [string, Handler][],
  answer(prefix: string, handler: Handler) {
    this.handlers.unshift([prefix, handler])
  },
  lastLink(to: string): string {
    const mail = [...this.sent].reverse().find((m) => m.to === to)
    const link = mail?.text.match(/https:\/\/id\.test\/\S+/)?.[0]
    if (!link) throw new Error(`no link mailed to ${to}`)
    return link
  },
}

beforeEach(() => {
  outbound.sent.length = 0
  outbound.requests.length = 0
  outbound.handlers.length = 0
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init)
    outbound.requests.push(req.clone())
    if (req.url === 'https://api.resend.com/emails') {
      const body = (await req.json()) as Mail & { to: string | string[] }
      outbound.sent.push({ ...body, to: Array.isArray(body.to) ? body.to[0] : body.to })
      return Response.json({ id: 'mail-1' })
    }
    for (const [prefix, handler] of outbound.handlers) if (req.url.startsWith(prefix)) return handler(req)
    throw new Error(`unexpected outbound request: ${req.method} ${req.url}`)
  })
})

afterEach(() => {
  vi.restoreAllMocks()
})
