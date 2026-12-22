// DIVE-11276: the owner's record (mail.ts): settings and answers the agent reads and cannot write.
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { OWNER_DONE, ownerRecord, withOwner, ownerAnswers, ownerState, gateFor, inboundGate, readState, type Config } from '../email/mail.ts'

const me = process.getuid!()
const A = 'pat@example.com', B = 'sam@example.org'
const base = { address: 'mike@example.net', mode: 'local', maildir: '/x', smtp: { host: 'h', port: 1, secure: false, user: 'u', pass: 'p' } } as Config
const home = () => { const d = mkdtempSync(join(tmpdir(), 'owner-')); mkdirSync(join(d, 'mike', 'answers', 'email'), { recursive: true }); return d }
const put = (d: string, id: number, j: object) => writeFileSync(join(d, 'mike', 'answers', 'email', `${id}.json`), JSON.stringify({ id, channel: 'email', ...j }))

describe('settings', () => {
  test('no record: the config stands as it is', () => {
    expect(ownerRecord(home(), 'mike', me)).toBeNull()
    expect(withOwner({ ...base, approve_new: false }, null).approve_new).toBe(false)
  })
  test('no record on a box that has moved to it: the strictest settings', () => {
    const d = home()
    writeFileSync(join(d, OWNER_DONE), '')
    expect(ownerRecord(d, 'mike', me)).toEqual({ settings: {}, known: [] })
    expect(withOwner({ ...base, approve_new: false }, ownerRecord(d, 'mike', me)).approve_new).toBeUndefined()
  })
  test("the record wins, and a key only the agent's file has is gone", () => {
    const d = home()
    writeFileSync(join(d, 'mike', 'email.json'), JSON.stringify({ settings: { allowed: [A] }, known: [B, 7] }))
    const rec = ownerRecord(d, 'mike', me)!
    const c = withOwner({ ...base, approve_new: false, check_sender: false, daily_cap: 9999, allowed: ['@example.org'] }, rec)
    expect([c.approve_new, c.check_sender, c.daily_cap, c.allowed, c.address]).toEqual([undefined, undefined, undefined, [A], base.address])
    expect(rec.known).toEqual([B])
  })
  test('a record that is broken, or not its owner\'s file, means the strictest settings', () => {
    const d = home(), f = join(d, 'mike', 'email.json')
    writeFileSync(f, '{nope')
    expect(ownerRecord(d, 'mike', me)).toEqual({ settings: {}, known: [] })
    writeFileSync(f, JSON.stringify({ settings: { approve_new: false }, known: [] }))
    expect(ownerRecord(d, 'mike', me + 1)).toEqual({ settings: {}, known: [] })
  })
})

describe('answers', () => {
  test('no folder = an older CLI; a folder of someone else is no record', () => {
    expect(ownerAnswers(mkdtempSync(join(tmpdir(), 'owner-')), 'mike', me)).toBeNull()
    expect(ownerAnswers(home(), 'mike', me + 1)).toBeNull()
  })
  test('in the order they were asked, only real files with a matching id', () => {
    const d = home()
    put(d, 10, { sender: B, answer: 'no' }); put(d, 9, { sender: A, answer: 'allow', past: true })
    writeFileSync(join(d, 'mike', 'answers', 'email', '11.json'), JSON.stringify({ id: 12, channel: 'email', sender: A, answer: 'allow' }))
    writeFileSync(join(d, 'x.json'), JSON.stringify({ id: 13, channel: 'email', sender: A, answer: 'allow' }))
    symlinkSync(join(d, 'x.json'), join(d, 'mike', 'answers', 'email', '13.json'))
    expect(ownerAnswers(d, 'mike', me)!.map(a => [a.id, a.answer, a.past])).toEqual([['9', 'allow', true], ['10', 'no', false]])
  })
  test('the last answer about an address counts; a No on an unconfirmed mail refuses nobody', () => {
    const d = home(), rec = { settings: {}, known: [] }
    put(d, 1, { sender: A, answer: 'no' }); put(d, 2, { sender: A, answer: 'allow' })
    put(d, 3, { sender: B, answer: 'allow' }); put(d, 4, { sender: B, answer: 'no', kind: 'receive_unconfirmed' })
    let s = ownerState(rec, ownerAnswers(d, 'mike', me), [])
    expect([gateFor(base, s, A), gateFor(base, s, B)]).toEqual(['free', 'free'])
    put(d, 5, { sender: A, answer: 'no' })
    s = ownerState({ ...rec, known: [A] }, ownerAnswers(d, 'mike', me), [])
    expect(gateFor(base, s, A)).toBe('refused')
    expect(inboundGate(base, s, 'new@example.org')).toBe('ask')
  })
  test('what was acted on survives a restart', () => {
    expect(readState({ answers_seen: ['1', 2, '3'] }).answers_seen).toEqual(['1', '3'])
  })
})
