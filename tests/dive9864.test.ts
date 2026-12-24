// DIVE-9864 — <agent>@<name>.5dive.app: the box sends the header block and a
// hash of the body to 5dive, which signs and counts. Node builtins only.
import { describe, expect, test } from 'bun:test'
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import { relaxedBodyHash, splitMail, signVia, reportVia, bounceScope, bounceAdvice, ownerPausedLine, signerAuth, signerWhy, isBoxAppName, outsideSendBlock, type Signer } from '../email/mail.ts'

const dir = mkdtempSync(join(tmpdir(), 'dive9864-'))
const tokenFile = join(dir, 'connectord.env')
writeFileSync(tokenFile, 'FIVEDIVE_TOKEN=x\nCONNECTORD_TOKEN=box-token-1\n')
const S: Signer = { api: 'https://api.example.com/', token_file: tokenFile }
const MAIL = Buffer.from('From: felix@test-box.example.com\r\nTo: a@example.com\r\nSubject: hi\r\n\r\nHello  \r\nworld\r\n\r\n\r\n')

describe('relaxed body hash (RFC 6376 3.4.4)', () => {
  test('an empty body hashes the empty string', () => {
    expect(relaxedBodyHash(Buffer.alloc(0))).toBe('47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=')
  })
  test('trailing blanks and empty lines go; inner runs of blanks become one', () => {
    const want = createHash('sha256').update('Hello\r\nwo rld\r\n').digest('base64')
    expect(relaxedBodyHash(Buffer.from('Hello  \r\nwo \t rld\r\n\r\n\r\n'))).toBe(want)
    expect(relaxedBodyHash(Buffer.from('Hello\nwo rld'))).toBe(want)
  })
  test('splitMail keeps the header block without its blank line', () => {
    const { head, body } = splitMail(MAIL)
    expect(head.endsWith('Subject: hi')).toBe(true)
    expect(body.toString().startsWith('Hello')).toBe(true)
  })
})

type Call = { url: string; init: RequestInit }
const fakeFetch = (status: number, json: unknown, calls: Call[] = []) =>
  (async (url: string, init: RequestInit) => {
    calls.push({ url, init })
    return new Response(JSON.stringify(json), { status, headers: { 'content-type': 'application/json' } })
  }) as unknown as typeof fetch

describe('signVia', () => {
  test('sends the headers and the body hash, never the body, with the box token; puts the signature on top', async () => {
    const calls: Call[] = []
    const r = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(200, { signature: 'DKIM-Signature: v=1; d=5dive.app; b=abc' }, calls))
    expect(r.ok).toBe(true)
    if (r.ok) expect(r.raw.toString().startsWith('DKIM-Signature: v=1; d=5dive.app; b=abc\r\nFrom: ')).toBe(true)
    expect(calls[0].url).toBe('https://api.example.com/server/mail/sign')
    expect((calls[0].init.headers as Record<string, string>).authorization).toBe('Bearer box-token-1')
    const body = JSON.parse(String(calls[0].init.body))
    expect(body).toEqual({ agent: 'felix', to: 'a@example.com', headers: splitMail(MAIL).head, bodyHash: relaxedBodyHash(splitMail(MAIL).body) })
    expect(String(calls[0].init.body)).not.toContain('Hello')
  })
  test('a signature that is not one header is refused', async () => {
    const r = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(200, { signature: 'DKIM-Signature: x\r\nBcc: z@example.com' }))
    expect(r.ok).toBe(false)
  })
  test('a full day or a pause is "try later" (451); a refusal is final (550); words the agent can act on', async () => {
    const cap = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(429, { error: 'cap', why: 'felix sent its 50 mails today' }))
    expect(cap).toEqual({ ok: false, code: 451, why: 'felix sent its 50 mails today. Sending opens again after midnight UTC.' })
    const ro = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(403, { error: 'receive_only', why: 'self_hosted' }))
    expect(ro.ok === false && ro.code).toBe(550)
    expect(ro.ok === false && ro.why).toContain('receive mail')
    const down = await signVia(S, 'felix', 'a@example.com', MAIL, (async () => { throw new Error('offline') }) as unknown as typeof fetch)
    expect(down.ok === false && down.code).toBe(451)
  })
  test('DIVE-9924: a paced mail is "try later" (451) and says when sending opens again', async () => {
    const why = 'felix sends at most 2 mails a minute; sending opens again in 34 seconds (10:01:00 UTC)'
    const r = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(429, { error: 'pace', why, retry_after: 34 }))
    expect(r).toEqual({ ok: false, code: 451, why: `${why}. Send this mail again then, once.` })
  })
  test('no box token: nothing is sent', async () => {
    const calls: Call[] = []
    const r = await signVia({ api: S.api, token_file: join(dir, 'none') }, 'felix', 'a@example.com', MAIL, fakeFetch(200, {}, calls))
    expect(r.ok === false && r.code).toBe(451)
    expect(calls.length).toBe(0)
  })
  test('every refusal code has words', () => {
    for (const e of ['cap', 'pace', 'paused', 'stopped', 'bounced_address', 'receive_only', 'signed_before', 'bad_mail', 'dark', 'unavailable']) expect(signerWhy(e, undefined).length).toBeGreaterThan(10)
  })
})

describe('reportVia', () => {
  test('a bounce is reported with the agent and the address; the answer comes back whole', async () => {
    const calls: Call[] = []
    const said = { paused_hours: 0, stopped: false, bounced: 1 }
    expect(await reportVia(S, 'felix', 'bounce', 'guset@example.com', fakeFetch(200, said, calls))).toEqual(said)
    expect(calls[0].url).toBe('https://api.example.com/server/mail/report')
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ agent: 'felix', kind: 'bounce', to: 'guset@example.com' })
    expect(await reportVia(S, 'felix', 'bounce', 'guset@example.com', fakeFetch(503, {}))).toBe(null)
  })
})

describe('DIVE-11546: what a bounce shuts, in true words', () => {
  test('one bad address: the agent keeps writing to everyone else, and nothing is said to be paused', () => {
    const r = { paused_hours: 0, stopped: false, bounced: 1 }
    expect(bounceScope(r)).toBe('address')
    expect(bounceAdvice(r)).toContain('You can still write to everyone else')
    expect(bounceAdvice(r)).not.toMatch(/paused/)
  })
  test('three in a day: paused, with the count, to the agent and the owner', () => {
    const r = { paused_hours: 24, stopped: false, bounced: 3 }
    expect(bounceScope(r)).toBe('agent')
    expect(bounceAdvice(r)).toMatch(/^3 of your mails bounced in a day, so sending from this address is paused for 24 hours/)
    expect(ownerPausedLine('agent', 'Desk', 'desk@inn.example', 3)).toBe('Email: 3 mails from Desk (desk@inn.example) came back in one day, so Desk sends no mail for 24 hours. Receiving still works.')
  })
  test('the older API (one bounce paused, no count) is still told as it was', () => {
    const r = { paused_hours: 24, stopped: false }
    expect(bounceScope(r)).toBe('agent')
    expect(bounceAdvice(r)).toMatch(/^Sending from this address is paused for 24 hours/)
    expect(ownerPausedLine('agent', 'Desk', 'desk@inn.example', 0)).toContain('a mail from Desk (desk@inn.example) bounced, so Desk sends no mail for 24 hours')
  })
  test('the whole server; and no answer claims nothing', () => {
    expect(bounceScope({ paused_hours: 0, stopped: true, bounced: 1 })).toBe('server')
    expect(bounceAdvice({ stopped: true })).toContain('no mail for 30 days')
    expect(ownerPausedLine('server', 'Desk', 'desk@inn.example', 1)).not.toMatch(/three/i)
    expect(bounceScope(null)).toBeNull()
    expect(bounceAdvice(null)).toBe('')
  })
  test('a blocked address is final (550), and says the rest still goes', async () => {
    const r = await signVia(S, 'felix', 'guset@example.com', MAIL, fakeFetch(403, { error: 'bounced_address', why: 'an earlier mail from felix to guset@example.com bounced, so it gets no more for 7 days; mail to everyone else still goes' }))
    expect(r.ok === false && r.code).toBe(550)
    expect(r.ok === false && r.why).toMatch(/everyone else still goes\. Check the address/)
  })
})

// DIVE-9825 (main since e714b919) refuses every 5dive domain; a box's own
// <name>.5dive.app is the one exception, and only while 5dive signs its mail.
describe("the box's own 5dive.app name is the one exception to DIVE-9825", () => {
  const none = { dkimNotNeeded: false, dkimTxt: null, pubB64: null }
  test('signed by 5dive: <name>.5dive.app may send outside', () => {
    expect(outsideSendBlock({ domain: 'great-flint.5dive.app', ...none, signedBy5dive: true })).toBeNull()
    expect(outsideSendBlock({ domain: 'GREAT-FLINT.5dive.app.', ...none, signedBy5dive: true })).toBeNull()
  })
  test('not signed by 5dive: still refused, in the same words as before', () => {
    expect(outsideSendBlock({ domain: 'great-flint.5dive.app', ...none })).toContain("great-flint.5dive.app is 5dive's own domain")
    expect(outsideSendBlock({ domain: 'great-flint.5dive.app', ...none, signedBy5dive: false })).toContain("5dive's own domain")
  })
  test('signing never opens 5dive.app itself, a deeper name, or another 5dive domain', () => {
    for (const d of ['5dive.app', 'a.b.5dive.app', 'wavy-bloom.5dive.com', 'x.5dive.ai', '-bad.5dive.app'])
      expect(outsideSendBlock({ domain: d, ...none, signedBy5dive: true })).toContain("5dive's own domain")
  })
  test('isBoxAppName: exactly one label under 5dive.app', () => {
    expect(isBoxAppName('bright-lark.5dive.app')).toBe(true)
    for (const d of ['5dive.app', 'a.b.5dive.app', 'x.5dive.com', 'x5dive.app', 'evil.com']) expect(isBoxAppName(d)).toBe(false)
  })
})

// Partner mail: a partner's box is <name>.<partner mail domain> (say mail.example), signed by the same
// API (d=mail.example). Its outside mail goes once signed; nothing the agent or the client reads names 5dive.
describe("Partner mail: a partner's mail domain, signed centrally", () => {
  const none = { dkimNotNeeded: false, dkimTxt: null, pubB64: null }
  test('signed: <name>.mail.example may send outside with no key on the box', () => {
    expect(outsideSendBlock({ domain: 'calm-lake.mail.example', ...none, signedBy5dive: true })).toBeNull()
  })
  test('not signed: it needs its own DKIM record, as any domain of a client', () => {
    expect(outsideSendBlock({ domain: 'calm-lake.mail.example', ...none })).toContain('DNS records for calm-lake.mail.example')
  })
  test("the signer's words name no platform", () => {
    for (const e of ['cap', 'pace', 'paused', 'stopped', 'bounced_address', 'receive_only', 'signed_before', 'bad_mail', 'dark', 'unavailable'])
      for (const why of [undefined, 'not_hetzner', 'self_hosted'])
        expect(signerWhy(e, why)).not.toMatch(/5dive/i)
  })
  test('no box token: refused in words that name no platform', async () => {
    const r = await signVia({ api: 'https://api.example.com', token_file: '/nonexistent/conn.env' }, 'ann', 'a@example.com', Buffer.from('From: ann@calm-lake.mail.example\r\n\r\nhi\r\n'), (async () => { throw new Error('no call expected') }) as unknown as typeof fetch)
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.why).not.toMatch(/5dive/i)
  })
})

// DIVE-11025: the API is asked with box-api.env's key (next to connectord.env, or key_file);
// the connectord.env key only while box-api.env is absent or empty; unreadable gives none.
describe("the box's key for the API", () => {
  const kd = join(dir, 'k11025'); mkdirSync(kd)
  const conn = join(kd, 'connectord.env'); writeFileSync(conn, 'CONNECTORD_TOKEN=dash\n')
  const box = join(kd, 'box-api.env')
  const K: Signer = { api: 'https://api.example.com', token_file: conn }
  test('box-api.env next to connectord.env wins, also for a server.json with no key_file', async () => {
    writeFileSync(box, 'BOX_API_TOKEN="boxkey"\n')
    expect(signerAuth(K)).toBe('Bearer boxkey')
    const calls: Call[] = []
    await signVia(K, 'felix', 'a@example.com', MAIL, fakeFetch(200, { signature: 'DKIM-Signature: v=1' }, calls))
    expect(calls.length).toBe(1)
    expect(JSON.stringify(calls[0])).toContain('Bearer boxkey')
    expect(JSON.stringify(calls[0])).not.toContain('dash')
  })
  test('key_file names it when set', () => {
    const other = join(kd, 'other.env'); writeFileSync(other, 'BOX_API_TOKEN=elsewhere\n')
    expect(signerAuth({ ...K, key_file: other })).toBe('Bearer elsewhere')
  })
  test('box-api.env empty or with no key: the connectord.env key', () => {
    writeFileSync(box, ''); expect(signerAuth(K)).toBe('Bearer dash')
    writeFileSync(box, 'BOX_API_TOKEN=\nOTHER=1\n'); expect(signerAuth(K)).toBe('Bearer dash')
  })
  test('no box-api.env: the connectord.env key', () => {
    expect(signerAuth({ ...K, key_file: join(kd, 'absent.env') })).toBe('Bearer dash')
  })
  test('box-api.env there but unreadable: no key at all, and nothing is sent', async () => {
    const locked = join(kd, 'locked.env'); writeFileSync(locked, 'BOX_API_TOKEN=boxkey\n'); chmodSync(locked, 0)
    const unreadable = process.getuid?.() === 0 ? kd : locked // root reads any file; a directory stands in
    expect(signerAuth({ ...K, key_file: unreadable })).toBeNull()
    const calls: Call[] = []
    const r = await signVia({ ...K, key_file: unreadable }, 'felix', 'a@example.com', MAIL, fakeFetch(200, {}, calls))
    expect(r.ok === false && r.code).toBe(451)
    expect(calls.length).toBe(0)
  })
})
