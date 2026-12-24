// DIVE-11539 — an open door for a hotel's desk, and notices from sites the owner named.
import { describe, expect, test } from 'bun:test'
import { emptyState, readState, inboundGate, noticeSite, openDoorSlot, openDoorStranger, OPEN_DOOR_HOURLY, type Config } from '../email/mail.ts'

const cfg = { address: 'desk@h.example.com', mode: 'local', smtp: {} as any, approve_inbound: false } as Config
const T = Date.parse('2026-12-24T01:00:00Z'), OK = { ok: true, why: 'dkim=pass' }

describe('open door', () => {
  test('a stranger is one the closed door would have asked about; known, listed and refused people are not', () => {
    const s = emptyState(); s.known = ['back@guest.test']; s.refused = ['no@guest.test']
    const c = { ...cfg, allowed: ['@agency.test'] }
    expect(['new@guest.test', 'back@guest.test', 'x@agency.test', 'no@guest.test'].map(a => openDoorStranger(c, s, a, OK))).toEqual([true, false, false, false])
    expect(openDoorStranger({ ...c, approve_inbound: true }, s, 'new@guest.test', OK)).toBe(false)
  })
  test('open to strangers, not to fakes: an unconfirmed stranger, colleague or known sender still waits', () => {
    const s = emptyState(); s.known = ['back@guest.test']; const no = { ok: false, why: 'dkim=fail' }
    const all = ['new@guest.test', 'theo@h.example.com', 'back@guest.test']
    expect(all.map(a => inboundGate(cfg, s, a, OK))).toEqual(['free', 'free', 'free'])
    expect(all.map(a => inboundGate(cfg, s, a, no))).toEqual(['ask', 'ask', 'ask'])
    expect(inboundGate({ ...cfg, check_sender: false }, s, 'new@guest.test', no)).toBe('free')
  })
  test('so many an hour, then again the next hour; the count survives a restart', () => {
    let s = emptyState()
    for (let i = 0; i < OPEN_DOOR_HOURLY; i++) expect(openDoorSlot(s, T + i * 1000)).toBe(true)
    s = readState(JSON.parse(JSON.stringify(s)))
    expect([openDoorSlot(s, T + 3599_000), openDoorSlot(s, T + 3600_000)]).toEqual([false, true])
  })
  test('a clock that was ahead does not shut the door for good', () => {
    const s = emptyState(); s.open_door = { at: new Date(T + 9e9).toISOString(), n: 99 }
    expect(openDoorSlot(s, T)).toBe(true)
  })
})

describe('notices', () => {
  test('the named site and its subdomains, nobody else', () => {
    const c = { ...cfg, notices: ['booking.com', 'airbnb.com'] }
    expect(['a@booking.com', 'x@guest.booking.com', 'automated@airbnb.com', 'a@booking.com.evil.test', 'a@notbooking.com', 'a@gmail.com'].map(a => noticeSite(c, a)))
      .toEqual(['booking.com', 'booking.com', 'airbnb.com', null, null, null])
  })
  test('a public mailbox provider or junk in the list names nobody; no list, no notices', () => {
    expect(noticeSite({ ...cfg, notices: ['gmail.com', 'x', null as any] }, 'a@gmail.com')).toBeNull()
    expect(noticeSite(cfg, 'a@booking.com')).toBeNull()
  })
})
