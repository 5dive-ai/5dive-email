// DIVE-9864 — <agent>@<name>.5dive.app: the box sends the header block and a
// hash of the body to 5dive, which signs and counts. Node builtins only.
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import { relaxedBodyHash, splitMail, signVia, reportVia, signerWhy, type Signer } from '../email/mail.ts'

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
    const cap = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(429, { error: 'cap', why: 'felix sent its 20 mails today' }))
    expect(cap).toEqual({ ok: false, code: 451, why: 'felix sent its 20 mails today. Sending opens again after midnight UTC.' })
    const ro = await signVia(S, 'felix', 'a@example.com', MAIL, fakeFetch(403, { error: 'receive_only', why: 'self_hosted' }))
    expect(ro.ok === false && ro.code).toBe(550)
    expect(ro.ok === false && ro.why).toContain('receive mail')
    const down = await signVia(S, 'felix', 'a@example.com', MAIL, (async () => { throw new Error('offline') }) as unknown as typeof fetch)
    expect(down.ok === false && down.code).toBe(451)
  })
  test('no box token: nothing is sent', async () => {
    const calls: Call[] = []
    const r = await signVia({ api: S.api, token_file: join(dir, 'none') }, 'felix', 'a@example.com', MAIL, fakeFetch(200, {}, calls))
    expect(r.ok === false && r.code).toBe(451)
    expect(calls.length).toBe(0)
  })
  test('every refusal code has words', () => {
    for (const e of ['cap', 'paused', 'stopped', 'receive_only', 'signed_before', 'bad_mail', 'dark', 'unavailable']) expect(signerWhy(e, undefined).length).toBeGreaterThan(10)
  })
})

describe('reportVia', () => {
  test('a bounce is reported for the agent; the answer says paused or stopped', async () => {
    const calls: Call[] = []
    expect(await reportVia(S, 'felix', 'bounce', fakeFetch(200, { paused_hours: 24, stopped: false }, calls))).toEqual({ paused_hours: 24, stopped: false })
    expect(calls[0].url).toBe('https://api.example.com/server/mail/report')
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ agent: 'felix', kind: 'bounce' })
    expect(await reportVia(S, 'felix', 'bounce', fakeFetch(503, {}))).toBe(null)
  })
})
