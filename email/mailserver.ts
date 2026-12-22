// email/mailserver.ts — OpenAgent Mail, the box's own mail server
// (DIVE-8315 option B). One small process for a domain or subdomain the firm
// points at this box (mike@ai.firm.com):
//
//   :25   (MX)          takes mail for <agent>@<domain> from anyone, for known
//                       agents only, and drops it into the agent's maildir.
//                       Internet or office LAN alike; works with the internet off.
//   127.0.0.1:587       the agents' own submission port: each agent logs in with
//                       its address and the password `email connect` gave it,
//                       and may send only as itself. Mail to another agent here
//                       is handed over directly; anything else goes out through
//                       the firm's relay when one is set (the default advice:
//                       a new server's own mail often lands in spam), else
//                       straight to the recipient's MX, DKIM-signed.
//
// Who the agent may write to is the channel's send gate, before a mail reaches
// :587. For an agent with an owner's record (DIVE-11276, mail.ts OWNER_DIR) this
// server asks the same question of that record. It also refuses to be an open relay and to let one agent
// send as another.
//
// Config: /etc/5dive/mail/server.json (root, 0600), written by
// `sudo 5dive email server setup` and `… connect --self-hosted`:
//   { domain, hostname, dkim: {selector, key}, relay?: Endpoint,
//     agents: { <name>: { maildir, uid, gid, pass_sha256 } }, max_bytes? }
//
// DIVE-8405, every mail the MX takes, before an agent can see it:
//   * the sender check: SPF, DKIM and DMARC (mailauth), written on TOP of the
//     mail as Authentication-Results; any such header a sender wrote in under
//     this server's name, and any X-OpenAgent-* header, is stripped first. The
//     channel trusts the topmost one only (mail.ts senderCheck).
//   * viruses: ClamAV's clamd on this box (OAMAIL_CLAMD, a socket or host:port).
//     An infected mail is DROPPED, one line in <maildir>/filtered.log; the
//     channel tells the owner once a day. No clamd = delivered, marked unscanned.
//   * spam: rspamd on this box (OAMAIL_RSPAMD). Spam lands in the agent's spam
//     folder (<maildir>/.Spam), never in new/, so it never reaches the agent or
//     the owner. No rspamd = only the GTUBE test string is caught.
// Per agent, the owner can switch spam or virus off: agents.<a>.spam/virus=false.
// Signatures update by themselves when the box is online (freshclam, rspamd's
// own maps); nothing is sent to a cloud scanner.
//
// Outbound mail that cannot go yet waits in /var/lib/5dive/mail/queue and is
// retried for two days; a final failure lands in the sender's own maildir as a
// plain note, so the agent learns its mail did not arrive.

import { readFileSync, writeFileSync, mkdirSync, renameSync, readdirSync, rmSync, chownSync, existsSync, appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { createHash, createPublicKey, randomUUID, timingSafeEqual } from 'node:crypto'
import { resolveMx, resolve as dnsResolve } from 'node:dns/promises'
import { connect as netConnect } from 'node:net'
import { authenticate } from 'mailauth'
import { hostname as osHost, networkInterfaces } from 'node:os'
import { SMTPServer } from 'smtp-server'
import nodemailer from 'nodemailer'
import { normAddr, domainOf, stripHeaders, headerValues, parseAuthResults, rspamdVerdict, builtinSpam, clamdVerdict, filterHeaderValue, FILTER_HEADER, isOurDomain, isBoxAppName, outsideSendBlock, signVia, reportVia, OWNER_DIR as OWNER_HOME, ownerRecord, ownerAnswers, ownerState, withOwner, gateFor, inboundGate, senderCheck, remember, type Config, type OwnerRecord, type State, type Endpoint, type SpamVerdict, type Signer } from './mail.ts'

const CONF = process.env.OAMAIL_CONFIG || '/etc/5dive/mail/server.json'
const SPOOL = process.env.OAMAIL_SPOOL || '/var/lib/5dive/mail'
const QUEUE = join(SPOOL, 'queue')
const LOG = join(SPOOL, 'mail.log')
const MX_PORT = Number(process.env.OAMAIL_MX_PORT || 25)
const SUB_PORT = Number(process.env.OAMAIL_SUB_PORT || 587)
const SUB_HOST = process.env.OAMAIL_SUB_HOST || '127.0.0.1'
const RETRY_FOR_MS = 48 * 3600_000
// Run under Node (`node --experimental-strip-types`, Node >= 22.6): Bun 1.3's
// server-side STARTTLS upgrade never completes (measured 2026-11-13: the client
// times out after EHLO/STARTTLS). Under Bun the servers offer no STARTTLS, so
// senders fall back to plain SMTP instead of hanging.
const UNDER_BUN = typeof (globalThis as any).Bun !== 'undefined'
const NO_TLS = UNDER_BUN ? ['STARTTLS'] : []

type AgentBox = { maildir: string; uid: number; gid: number; pass_sha256: string; spam?: boolean; virus?: boolean }
// DIVE-9864: `signer` set = the domain is this box's <name>.5dive.app; 5dive signs
// every outgoing mail (mail.ts signVia) and the box holds no key for it.
type Conf = { domain: string; hostname?: string; dkim?: { selector: string; key: string }; relay?: Endpoint; signer?: Signer; agents: Record<string, AgentBox>; max_bytes?: number }

function loadConf(): Conf {
  const c = JSON.parse(readFileSync(CONF, 'utf8'))
  if (typeof c.domain !== 'string' || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(c.domain)) throw new Error(`${CONF}: domain missing or bad`)
  c.agents = c.agents && typeof c.agents === 'object' ? c.agents : {}
  return c
}
// Read on every connection: `connect` adds an agent without a restart.
let conf = loadConf()
const reload = () => { try { conf = loadConf() } catch (e) { log(`config reload failed, keeping the old one: ${e}`) } }
const maxBytes = () => conf.max_bytes ?? 30 * 1024 * 1024
const helo = () => conf.hostname || osHost()

function log(line: string) {
  try {
    mkdirSync(SPOOL, { recursive: true, mode: 0o700 })
    appendFileSync(LOG, `${new Date().toISOString()}\t${line}\n`, { mode: 0o600 })
  } catch {}
  process.stderr.write(`oamail: ${line}\n`)
}

/** The agent an address belongs to on this box, or null. */
export function localAgent(c: Conf, addr: string | null): string | null {
  if (!addr || domainOf(addr) !== c.domain) return null
  const name = addr.slice(0, addr.lastIndexOf('@'))
  return Object.prototype.hasOwnProperty.call(c.agents, name) ? name : null
}

function dropInMaildir(agent: string, raw: Buffer, folder = '') {
  const a = conf.agents[agent]
  const root = folder ? join(a.maildir, folder) : a.maildir
  if (folder && !existsSync(a.maildir)) { mkdirSync(a.maildir, { recursive: true, mode: 0o700 }); chownSync(a.maildir, a.uid, a.gid) }
  const tmp = join(root, 'tmp'), nw = join(root, 'new')
  for (const d of [root, tmp, nw, join(root, 'cur')]) {
    if (!existsSync(d)) { mkdirSync(d, { recursive: true, mode: 0o700 }); chownSync(d, a.uid, a.gid) }
  }
  const name = `${Date.now()}.${randomUUID().slice(0, 12)}.${helo()}`
  writeFileSync(join(tmp, name), raw, { mode: 0o600 })
  chownSync(join(tmp, name), a.uid, a.gid)
  renameSync(join(tmp, name), join(nw, name))
}

// ── DIVE-11276: the first-mail rule, from root's files ──────────────────────
// SPOOL/known/<agent>.json: who this agent's mail was let in from, and who it was
// let out to, since its record was made (what came before is in the record).
const OWNER_DIR = process.env.OAMAIL_OWNER_DIR || OWNER_HOME
const OWNER_UID = process.getuid!()
const KNOWN_DIR = join(SPOOL, 'known')
function knownOf(agent: string): string[] {
  try { const l = JSON.parse(readFileSync(join(KNOWN_DIR, `${agent}.json`), 'utf8')); return Array.isArray(l) ? l.filter(x => typeof x === 'string') : [] } catch { return [] }
}
function addKnown(agent: string, addrs: string[]) {
  const l = knownOf(agent)
  if (addrs.every(a => l.includes(a))) return
  for (const a of addrs) remember(l, a)
  mkdirSync(KNOWN_DIR, { recursive: true, mode: 0o700 })
  writeFileSync(join(KNOWN_DIR, `.${agent}`), JSON.stringify(l.slice(-5000)), { mode: 0o600 })
  renameSync(join(KNOWN_DIR, `.${agent}`), join(KNOWN_DIR, `${agent}.json`))
}
/** The agent's settings and people by the owner's record; null = it has none, and the channel's gate is the only one. */
function ownerView(agent: string): { cfg: Config; state: State } | null {
  const rec: OwnerRecord | null = ownerRecord(OWNER_DIR, agent, OWNER_UID)
  if (!rec) return null
  const cfg = withOwner({ address: `${agent}@${conf.domain}`, mode: 'local' } as Config, rec)
  return { cfg, state: ownerState(rec, ownerAnswers(OWNER_DIR, agent, OWNER_UID), knownOf(agent)) }
}
function firstMailBlock(agent: string, addr: string): string | null {
  const v = ownerView(agent)
  if (!v) return null
  const g = gateFor(v.cfg, v.state, addr)
  if (g === 'free') return null
  return g === 'refused' ? `your owner said no to mailing ${addr}` : `your owner has not allowed mail to ${addr} yet`
}
function noteSender(agent: string, from: string, auth: string) {
  const addr = normAddr(from), v = addr ? ownerView(agent) : null
  if (!addr || !v) return
  const check = senderCheck(headerValues(auth, 'authentication-results')[0], addr)
  if (inboundGate(v.cfg, v.state, addr, check) === 'free') addKnown(agent, [addr])
}

function readAll(stream: NodeJS.ReadableStream, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const parts: Buffer[] = []
    let n = 0
    stream.on('data', (b: Buffer) => { n += b.length; if (n <= limit) parts.push(b) })
    stream.on('end', () => (n > limit ? reject(Object.assign(new Error('message too large'), { responseCode: 552 })) : resolve(Buffer.concat(parts))))
    stream.on('error', reject)
  })
}

// ── DIVE-8405: the checks ───────────────────────────────────────────────────
// OAMAIL_DNS_FILE: the harness's stand-in for DNS ({"<name>": [["txt"]]}), so
// the sender check runs with no network. Never set on a box.
const dnsFile = process.env.OAMAIL_DNS_FILE
const resolver = dnsFile
  ? async (name: string, rr: string) => {
      const map = JSON.parse(readFileSync(dnsFile, 'utf8'))
      const v = map[`${rr} ${name.toLowerCase()}`] ?? (rr === 'TXT' ? map[name.toLowerCase()] : undefined)
      if (v) return v
      throw Object.assign(new Error(`no ${rr} ${name}`), { code: 'ENOTFOUND' })
    }
  : (name: string, rr: string) => dnsResolve(name, rr as any)

const authLabel = (v: string) => parseAuthResults(v).id === helo().toLowerCase()

async function senderHeaders(raw: Buffer, s: any): Promise<string> {
  try {
    const r: any = await authenticate(raw, {
      ip: String(s.remoteAddress ?? '').replace(/^::ffff:/, ''), helo: s.hostNameAppearsAs || '',
      sender: s.envelope?.mailFrom ? s.envelope.mailFrom.address : '', mta: helo(), resolver,
      disableArc: true, disableBimi: true,
    })
    return String(r.headers ?? '').replace(/\r?\n/g, '\r\n')
  } catch (e: any) {
    log(`sender check failed: ${e?.message ?? e}`)
    return `Authentication-Results: ${helo()}; dmarc=temperror (the check failed)\r\n`
  }
}

const RSPAMD = process.env.OAMAIL_RSPAMD || 'http://127.0.0.1:11333'
async function spamCheck(raw: Buffer, s: any, rcpts: string[]): Promise<SpamVerdict> {
  try {
    const h: Record<string, string> = { IP: String(s.remoteAddress ?? '').replace(/^::ffff:/, ''), Helo: s.hostNameAppearsAs || '', 'MTA-Name': helo() }
    if (s.envelope?.mailFrom) h.From = s.envelope.mailFrom.address
    if (rcpts[0]) h.Rcpt = rcpts[0]
    const r = await fetch(`${RSPAMD}/checkv2`, { method: 'POST', headers: h, body: raw, signal: AbortSignal.timeout(20_000) })
    if (r.ok) return rspamdVerdict(await r.json())
    log(`spam filter answered ${r.status}: only the test string is caught`)
  } catch {}
  return builtinSpam(raw)
}

const CLAMD = process.env.OAMAIL_CLAMD || '/run/clamav/clamd.ctl'
/** ClamAV over INSTREAM; null when no scanner answers. */
function virusCheck(raw: Buffer): Promise<{ infected: boolean; name?: string } | null> {
  return new Promise(resolve => {
    const m = CLAMD.match(/^([^/:]+):(\d+)$/)
    if (!m && !existsSync(CLAMD)) return resolve(null)
    const sock = m ? netConnect(Number(m[2]), m[1]) : netConnect(CLAMD)
    let reply = ''
    const done = (v: { infected: boolean; name?: string } | null) => { sock.destroy(); resolve(v) }
    sock.setTimeout(60_000, () => done(null))
    sock.on('error', () => done(null))
    sock.on('data', d => { reply += d.toString() })
    sock.on('end', () => done(clamdVerdict(reply)))
    sock.on('connect', () => {
      sock.write('zINSTREAM\0')
      for (let i = 0; i < raw.length; i += 64 * 1024) {
        const c = raw.subarray(i, i + 64 * 1024), n = Buffer.alloc(4)
        n.writeUInt32BE(c.length)
        sock.write(n); sock.write(c)
      }
      sock.write(Buffer.alloc(4))
    })
  })
}

function noteFiltered(agent: string, kind: 'virus' | 'spam', from: string, detail: string) {
  const a = conf.agents[agent]
  try {
    const f = join(a.maildir, 'filtered.log')
    appendFileSync(f, `${new Date().toISOString()}\t${kind}\t${from.replace(/\s/g, '')}\t${detail.replace(/\s+/g, ' ').slice(0, 120)}\n`, { mode: 0o600 })
    chownSync(f, a.uid, a.gid)
  } catch (e) { log(`could not note a filtered mail for ${agent}: ${e}`) }
}

const stamp = (peer: string, by: string) => Buffer.from(`Received: from ${peer.replace(/[^0-9a-fA-F.:]/g, '')} by ${by} with ESMTP; ${new Date().toUTCString()}\r\n`)

// ── :25, the MX ─────────────────────────────────────────────────────────────
const mxOpts: ConstructorParameters<typeof SMTPServer>[0] = {
  name: helo(),
  banner: 'OpenAgent Mail',
  authOptional: true,
  disabledCommands: ['AUTH', ...NO_TLS],
  size: 30 * 1024 * 1024,
  logger: false,
  onConnect(_s, cb) { reload(); cb() },
  onRcptTo(addr, _s, cb) {
    const a = localAgent(conf, normAddr(addr.address))
    if (!a) return cb(Object.assign(new Error('no such mailbox here'), { responseCode: 550 }))
    cb()
  },
  async onData(stream, session, cb) {
    try {
      // What a sender wrote in under OUR name is not ours: stripped before anything reads it.
      const body = stripHeaders(await readAll(stream, maxBytes()), (n, v) => n.startsWith('x-openagent-') || (n === 'authentication-results' && authLabel(v)))
      const to = [...new Set(session.envelope.rcptTo.map(r => localAgent(conf, normAddr(r.address))).filter(Boolean) as string[])]
      const from = normAddr(headerValues(body, 'from')[0]) ?? (session.envelope.mailFrom ? String(session.envelope.mailFrom.address) : '-')
      const auth = await senderHeaders(body, session)
      const wantVirus = to.some(a => conf.agents[a].virus !== false), wantSpam = to.some(a => conf.agents[a].spam !== false)
      const virus = wantVirus ? await virusCheck(body) : null
      const spam = wantSpam && !virus?.infected ? await spamCheck(body, session, session.envelope.rcptTo.map(r => r.address)) : null
      const fh = (a: string) => Buffer.from(`${FILTER_HEADER}: ${filterHeaderValue({ spam: conf.agents[a].spam === false ? null : spam, virus: virus && conf.agents[a].virus !== false ? 'clean' : 'unscanned' })}\r\n`)
      const where: string[] = []
      for (const a of to) {
        if (virus?.infected && conf.agents[a].virus !== false) { noteFiltered(a, 'virus', from, virus.name ?? ''); where.push(`${a}:virus-dropped`); continue }
        const raw = Buffer.concat([stamp(session.remoteAddress, helo()), fh(a), Buffer.from(auth), body])
        if (spam?.spam && conf.agents[a].spam !== false) { dropInMaildir(a, raw, '.Spam'); noteFiltered(a, 'spam', from, `score ${spam.score ?? 'test'}`); where.push(`${a}:spam`); continue }
        try { noteSender(a, from, auth) } catch (e) { log(`known senders of ${a} not updated: ${e}`) } // before the drop: the agent may answer at once
        dropInMaildir(a, raw)
        where.push(a)
      }
      log(`in\tfrom=${session.remoteAddress}\tto=${where.join(',')}\tbytes=${body.length}${virus ? '' : '\tunscanned'}`)
      cb()
    } catch (e: any) {
      log(`in refused: ${e?.message ?? e}`)
      cb(e)
    }
  },
}
const mx = new SMTPServer(mxOpts)

// ── DIVE-9825: may this box send to outside addresses at all? ─────────────
// Mail sent straight out passes DMARC only through this box's DKIM signature,
// so it is refused AT SUBMISSION (a 5xx the sending agent or app sees: no
// "sent", no bounce two hops later) while <selector>._domainkey.<domain> does
// not carry this box's key, and always from one of 5dive's own domains.
// A refusal is re-checked after a minute, so publishing the record is enough.
// Office-only box (`5dive config local-only`, email not let out): the same files bin/email reads.
const LOCAL_ONLY = process.env.FIVE_LOCAL_ONLY_FILE || '/etc/5dive/local-only'
const officeOnly = () => {
  if (!existsSync(LOCAL_ONLY)) return false
  try { return !readFileSync(process.env.FIVE_LOCAL_ONLY_ALLOW_FILE || join(LOCAL_ONLY, '..', 'local-only.allow'), 'utf8').split('\n').some(l => l.trim() === 'email') } catch { return true }
}
const RECHECK_MS = Number(process.env.OAMAIL_DKIM_RECHECK_MS || 60_000)
let blockCache: { key: string; at: number; why: string | null } | null = null
async function outsideBlock(): Promise<string | null> {
  const d = conf.dkim
  const dkimNotNeeded = !!conf.relay || officeOnly()
  const signedBy5dive = !!conf.signer
  const key = `${conf.domain}|${d?.selector ?? ''}|${d?.key ?? ''}|${dkimNotNeeded}|${signedBy5dive}`
  if (blockCache && blockCache.key === key && Date.now() - blockCache.at < (blockCache.why ? RECHECK_MS : 600_000)) return blockCache.why
  let pub: string | null = null, txt: string[][] | null = null
  if (!isOurDomain(conf.domain) && !dkimNotNeeded && d) { // (a 5dive.app signer has no d)
    try { pub = createPublicKey(readFileSync(d.key, 'utf8')).export({ type: 'spki', format: 'der' }).toString('base64') } catch (e) { log(`the DKIM key cannot be read: ${e}`) }
    try {
      txt = (await resolver(`${d.selector}._domainkey.${conf.domain}`, 'TXT')) as string[][]
    } catch (e: any) {
      // Not there at all is an answer; a DNS failure is not, and refuses nothing.
      if (e?.code !== 'ENOTFOUND' && e?.code !== 'ENODATA') { log(`the DKIM record check failed (${e?.code ?? e}); not refusing on it`); return null }
    }
  }
  const why = outsideSendBlock({ domain: conf.domain, dkimNotNeeded, dkimTxt: txt, pubB64: pub, signedBy5dive })
  blockCache = { key, at: Date.now(), why }
  return why
}

// ── 127.0.0.1:587, the agents' submission port ──────────────────────────────
function passOk(agent: string, pass: string): boolean {
  const want = Buffer.from(conf.agents[agent]?.pass_sha256 ?? '', 'hex')
  const got = createHash('sha256').update(pass).digest()
  return want.length === 32 && timingSafeEqual(want, got)
}

const sub = new SMTPServer({
  name: helo(),
  banner: 'OpenAgent Mail submission',
  authMethods: ['PLAIN', 'LOGIN'],
  allowInsecureAuth: true, // 127.0.0.1 only
  disabledCommands: ['STARTTLS'], // loopback: nothing to protect on the wire
  size: 30 * 1024 * 1024,
  logger: false,
  onConnect(s, cb) {
    reload()
    if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(s.remoteAddress)) return cb(new Error('local only'))
    cb()
  },
  onAuth(auth, _s, cb) {
    const a = localAgent(conf, normAddr(auth.username))
    if (!a || !passOk(a, String(auth.password ?? ''))) return cb(new Error('bad login'))
    cb(null, { user: a })
  },
  onMailFrom(addr, s, cb) {
    if (localAgent(conf, normAddr(addr.address)) !== s.user) return cb(Object.assign(new Error('send as yourself only'), { responseCode: 553 }))
    cb()
  },
  async onRcptTo(addr, s, cb) {
    // A colleague on this box always; anyone else only when the mail can arrive.
    if (localAgent(conf, normAddr(addr.address))) return cb()
    const to = normAddr(addr.address)
    const first = to ? firstMailBlock(s.user as unknown as string, to) : 'not an address'
    if (first) {
      log(`out refused\tagent=${s.user}\tto=${to ?? '-'}\towner has not allowed it`)
      return cb(Object.assign(new Error(first), { responseCode: 550 }))
    }
    const why = await outsideBlock().catch(() => null)
    if (!why) return cb()
    log(`out refused\tagent=${s.user}\tto=${normAddr(addr.address) ?? '-'}\t${isOurDomain(conf.domain) ? "5dive's domain" : 'DKIM record not published'}`)
    cb(Object.assign(new Error(why), { responseCode: 550 }))
  },
  async onData(stream, s, cb) {
    try {
      const raw = await readAll(stream, maxBytes())
      const from = normAddr(s.envelope.mailFrom && s.envelope.mailFrom.address)!
      const rcpts = s.envelope.rcptTo.map(r => normAddr(r.address)).filter(Boolean) as string[]
      const local = rcpts.filter(r => localAgent(conf, r))
      // A colleague agent on this box logged in as itself: that is the sender check.
      let clean = stripHeaders(raw, n => n.startsWith('x-openagent-'))
      const away = rcpts.filter(r => !localAgent(conf, r))
      // DIVE-9864: on 5dive.app every outside mail is signed by 5dive, one
      // recipient per mail, and refused here (the agent sees why) when 5dive says no.
      if (conf.signer && away.length) {
        if (away.length > 1 || local.length) return cb(Object.assign(new Error('from this address a mail goes to one person: send one mail per recipient'), { responseCode: 550 }))
        const sg = await signVia(conf.signer, s.user, away[0], clean)
        if (!sg.ok) { log(`out refused by 5dive\tagent=${s.user}\t${sg.why}`); return cb(Object.assign(new Error(sg.why), { responseCode: sg.code })) }
        clean = sg.raw
      }
      for (const r of local) dropInMaildir(localAgent(conf, r)!, Buffer.concat([stamp('127.0.0.1', helo()), Buffer.from(`Authentication-Results: ${helo()}; auth=pass smtp.auth=${from}\r\n`), clean]))
      if (away.length && ownerRecord(OWNER_DIR, String(s.user), OWNER_UID)) try { addKnown(String(s.user), away) } catch (e) { log(`known addresses of ${s.user} not updated: ${e}`) }
      if (away.length) enqueue({ id: randomUUID(), from, to: away, raw: clean.toString('base64'), first: Date.now(), tries: 0, next: 0 })
      log(`out\tagent=${s.user}\tlocal=${local.length}\tqueued=${away.length}`)
      cb()
      void drain()
    } catch (e: any) {
      cb(e)
    }
  },
})

// ── the outbound queue ──────────────────────────────────────────────────────
type Job = { id: string; from: string; to: string[]; raw: string; first: number; tries: number; next: number; last_error?: string }

function enqueue(j: Job) {
  mkdirSync(QUEUE, { recursive: true, mode: 0o700 })
  writeFileSync(join(QUEUE, `.${j.id}`), JSON.stringify(j), { mode: 0o600 })
  renameSync(join(QUEUE, `.${j.id}`), join(QUEUE, `${j.id}.json`))
}

function dkimOpt() {
  const d = conf.dkim
  if (!d) return undefined
  try {
    return { domainName: conf.domain, keySelector: d.selector, privateKey: readFileSync(d.key, 'utf8') }
  } catch {
    return undefined
  }
}

async function sendVia(t: Parameters<typeof nodemailer.createTransport>[0], j: Job, to: string[]) {
  const tr = nodemailer.createTransport(t as any)
  try {
    await tr.sendMail({ envelope: { from: j.from, to }, raw: Buffer.from(j.raw, 'base64') })
  } finally {
    tr.close()
  }
}

/** Deliver one job: through the relay, or to each recipient domain's MX. Returns recipients still owed. */
async function deliverJob(j: Job): Promise<{ left: string[]; permanent: string[]; error?: string }> {
  const dkim = conf.signer ? undefined : dkimOpt() // 5dive.app: signed already
  const r = conf.relay
  if (r) {
    try {
      const loop = r.host === '127.0.0.1' || r.host === 'localhost' || r.host === '::1'
      await sendVia({ host: r.host, port: r.port, secure: r.secure, requireTLS: !r.secure && !loop, ignoreTLS: loop, auth: r.user ? { user: r.user, pass: r.pass } : undefined, name: helo(), dkim, connectionTimeout: 30_000 }, j, j.to)
      return { left: [], permanent: [] }
    } catch (e: any) {
      return (e?.responseCode ?? 0) >= 500 ? { left: [], permanent: j.to, error: String(e?.message ?? e) } : { left: j.to, permanent: [], error: String(e?.message ?? e) }
    }
  }
  const byDomain = new Map<string, string[]>()
  for (const t of j.to) byDomain.set(domainOf(t), [...(byDomain.get(domainOf(t)) ?? []), t])
  const left: string[] = [], permanent: string[] = []
  let error: string | undefined
  for (const [dom, rcpts] of byDomain) {
    let hosts: string[] = []
    try {
      hosts = (await resolveMx(dom)).sort((a, b) => a.priority - b.priority).map(m => m.exchange)
    } catch (e: any) {
      if (e?.code === 'ENOTFOUND' || e?.code === 'ENODATA') hosts = [dom] // RFC 5321: no MX → the A record
      else { left.push(...rcpts); error = `dns ${dom}: ${e?.code ?? e}`; continue }
    }
    let done = false
    for (const h of hosts) {
      try {
        await sendVia({ host: h, port: 25, secure: false, opportunisticTLS: true, tls: { rejectUnauthorized: false }, name: helo(), dkim, connectionTimeout: 30_000 }, j, rcpts)
        done = true
        break
      } catch (e: any) {
        error = `${h}: ${e?.message ?? e}`
        if ((e?.responseCode ?? 0) >= 500) { permanent.push(...rcpts); done = true; break }
      }
    }
    if (!done) left.push(...rcpts)
  }
  return { left, permanent, error }
}

function bounce(j: Job, rcpts: string[], why: string, paused?: { stopped?: boolean }) {
  const a = localAgent(conf, j.from)
  if (!a) return
  const pause = !paused ? '' : paused.stopped
    ? '\r\n\r\nThis server now sends no mail for 30 days: three mails bounced or were marked spam.'
    : '\r\n\r\nSending from this address is paused for 24 hours, so one bad address cannot hurt everyone\'s mail. Check the address before you write again.'
  const note = [
    `From: OpenAgent Mail <postmaster@${conf.domain}>`,
    `To: ${j.from}`,
    `Subject: Your mail did not arrive`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${randomUUID()}@${conf.domain}>`,
    'Auto-Submitted: auto-replied',
    // Only this server writes it: the MX and submission strip any X-OpenAgent-* a sender wrote.
    'X-OpenAgent-Bounce: 1',
    // DIVE-9864: the channel also tells the owner when sending was paused.
    ...(paused ? [`X-OpenAgent-Paused: ${paused.stopped ? 'server' : 'agent'}`] : []),
    'Content-Type: text/plain; charset=utf-8',
    '',
    `Your mail to ${rcpts.join(', ')} did not arrive: ${why.slice(0, 500)}${pause}`,
  ].join('\r\n')
  // A bounce is a note for the agent, not a person writing: marked so the
  // channel does not deliver it as a chat; it shows in the server log instead.
  dropInMaildir(a, Buffer.from(note))
}

let draining = false
async function drain() {
  if (draining) return
  draining = true
  try {
    let names: string[] = []
    try { names = readdirSync(QUEUE).filter(n => n.endsWith('.json')) } catch { return }
    for (const n of names) {
      const p = join(QUEUE, n)
      let j: Job
      try { j = JSON.parse(readFileSync(p, 'utf8')) } catch { rmSync(p, { force: true }); continue }
      if (j.next > Date.now()) continue
      const r = await deliverJob(j)
      if (r.permanent.length) {
        // DIVE-9864: on 5dive.app a hard bounce pauses this agent's sending (5dive counts it).
        const agent = conf.signer ? localAgent(conf, j.from) : null
        const paused = agent ? ((await reportVia(conf.signer!, agent, 'bounce')) ?? undefined) : undefined
        bounce(j, r.permanent, r.error ?? 'refused', paused)
        log(`out failed for good\tto=${r.permanent.join(',')}\t${r.error ?? ''}`) }
      if (!r.left.length) { rmSync(p, { force: true }); if (!r.permanent.length) log(`out delivered\tid=${j.id}\tto=${j.to.length}`); continue }
      j.to = r.left
      j.tries++
      j.last_error = r.error
      if (Date.now() - j.first > RETRY_FOR_MS) {
        bounce(j, r.left, `gave up after two days: ${r.error ?? ''}`)
        rmSync(p, { force: true })
        log(`out gave up\tto=${r.left.join(',')}`)
        continue
      }
      j.next = Date.now() + Math.min(60_000 * 2 ** Math.min(j.tries, 6), 3600_000)
      writeFileSync(p, JSON.stringify(j), { mode: 0o600 })
      log(`out retry later\tto=${r.left.join(',')}\t${r.error ?? ''}`)
    }
  } finally {
    draining = false
  }
}

// ── DIVE-9970: the MX that cannot listen says so ───────────────────────────
// On exact-swallow postfix already held :25: this MX never listened, wrote
// nothing, and setup reported success while every mail met postfix's "Relay
// access denied". Now a failed listen is one plain line in the log, the state
// `5dive email server status` reads ("receiving: down"), and a retry each minute.
const MX_HOST_SET = !!process.env.OAMAIL_MX_HOST  // a drop-in (behind postfix, or a hand fix) picked the address
const MX_HOST = process.env.OAMAIL_MX_HOST || '0.0.0.0'
const MX_STATE = join(SPOOL, 'mx.state')
const MX_RETRY_MS = Number(process.env.OAMAIL_MX_RETRY_MS || 60_000)
let mxUp = false, mxSaid = false, mxRetry: ReturnType<typeof setTimeout> | null = null
function mxState(line: string) {
  try { mkdirSync(SPOOL, { recursive: true, mode: 0o700 }); writeFileSync(MX_STATE, `${line}\n`, { mode: 0o644 }) } catch {}
}
export function mxDownWhy(e: any, port: number): string {
  if (e?.code === 'EADDRINUSE') return `another program already holds port ${port}`
  if (e?.code === 'EACCES') return `not allowed to use port ${port}`
  if (e?.code === 'EADDRNOTAVAIL') return `this server has no such address`
  return String(e?.code ?? e?.message ?? e).replace(/[\t\r\n]+/g, ' ').slice(0, 160)
}
function mxDown(why: string, where = `${MX_HOST}:${MX_PORT}`) {
  mxState(`down\t${where}\t${why}`)
  if (!mxSaid) log(`MX NOT listening on ${where}: ${why}. Mail to @${conf.domain} cannot come in (sudo 5dive email server status). Trying again every minute.`)
  mxSaid = true
  if (!mxRetry) mxRetry = setTimeout(() => { mxRetry = null; mxListen() }, MX_RETRY_MS)
}
function mxListen() {
  mx.listen(MX_PORT, MX_HOST, () => {
    mxUp = true; mxSaid = false
    mxState(`up\t${MX_HOST}:${MX_PORT}`)
    log(`MX listening on ${MX_HOST}:${MX_PORT} for @${conf.domain}`)
  })
}
const isListenErr = (e: any) => e?.syscall === 'listen' || e?.syscall === 'bind' || ['EADDRINUSE', 'EACCES', 'EADDRNOTAVAIL'].includes(e?.code)

// ── DIVE-10643: postfix holds 127.0.0.1:25 only, the MX takes the rest ─────
// On teal-fox postfix ran with inet_interfaces = loopback-only, for the box's
// own mail. 0.0.0.0:25 then never binds (EADDRINUSE), though <public IP>:25 is
// free, and 43 agent addresses got no mail for 5.5 days. So when the wildcard
// is taken and no drop-in chose an address, the MX listens on each of the
// box's own non-loopback addresses (IPv4 and IPv6) instead. A holder on every
// interface (postfix that takes outside mail) leaves each of them taken too:
// that box stays down here and is wired behind postfix by setup (DIVE-9970).
// New addresses (a second IP, DHCP) are picked up on the minute.
export const mxHostPort = (h: string, port: number) => h.includes(':') ? `[${h}]:${port}` : `${h}:${port}`
export function outsideAddrs(ifs: ReturnType<typeof networkInterfaces> = networkInterfaces()): string[] {
  const v4: string[] = [], v6: string[] = []
  for (const list of Object.values(ifs)) for (const a of list ?? []) {
    if (a.internal) continue
    const fam = String(a.family)
    if (fam === 'IPv4' || fam === '4') { if (!a.address.startsWith('127.')) v4.push(a.address) }
    else if (!/^fe[89ab]/i.test(a.address) && a.address !== '::1') v6.push(a.address)  // link-local needs a zone: no sender reaches it
  }
  return [...new Set([...v4, ...v6])]
}
const mxEach = new Map<string, SMTPServer>()
let mxEachTimer: ReturnType<typeof setInterval> | null = null, mxEachBusy = false
function listenOn(host: string): Promise<any> {
  const s = new SMTPServer(mxOpts)
  return new Promise(res => {
    let done = false
    const end = (e: any) => { if (done) return; done = true; if (!e) mxEach.set(host, s); res(e) }
    s.on('error', (e: any) => { if (!done && isListenErr(e)) return end(e); log(`mx error: ${e}`) })
    setTimeout(() => end(new Error('it did not start listening')), 10_000).unref?.()
    s.listen(MX_PORT, host, () => end(null))
  })
}
async function mxEachAddr(first: any) {
  if (mxEachBusy) return
  mxEachBusy = true
  try {
    const want = outsideAddrs().filter(h => !mxEach.has(h))
    const errs: [string, any][] = []
    for (const h of want) { const e = await listenOn(h); if (e) errs.push([h, e]) }
    const now = [...mxEach.keys()].map(h => mxHostPort(h, MX_PORT))
    if (now.length) {
      const was = mxUp
      mxUp = true; mxSaid = false
      if (mxRetry) { clearTimeout(mxRetry); mxRetry = null }
      mxState(`up\t${now.join(' ')}`)
      if (!was || want.length > errs.length) log(`MX listening on ${now.join(' ')} for @${conf.domain} (port ${MX_PORT} on all addresses is taken by another program, on this server only)`)
      for (const [h, e] of errs) log(`MX not listening on ${mxHostPort(h, MX_PORT)}: ${mxDownWhy(e, MX_PORT)}`)
      if (!mxEachTimer) mxEachTimer = setInterval(() => void mxEachAddr(null), MX_RETRY_MS)
      return
    }
    mxDown(mxDownWhy(first ?? errs[0]?.[1], MX_PORT), want.length ? `${MX_HOST}:${MX_PORT} or ${want.map(h => mxHostPort(h, MX_PORT)).join(' ')}` : undefined)
  } finally { mxEachBusy = false }
}
function mxFailed(e: any) {
  if (e?.code === 'EADDRINUSE' && !MX_HOST_SET) return void mxEachAddr(e)
  mxDown(mxDownWhy(e, MX_PORT))
}

if (/mailserver\.ts$/.test(process.argv[1] ?? '')) {
  mx.on('error', (e: any) => {
    // A listen that fails (not a sender's broken connection) means no mail comes in.
    if (!mxUp && isListenErr(e)) return mxFailed(e)
    log(`mx error: ${e}`)
  })
  sub.on('error', e => log(`submission error: ${e}`))
  mxState(`starting\t${MX_HOST}:${MX_PORT}`)
  mxListen()
  // A runtime that never reports the failed listen still gets it said.
  setTimeout(() => { if (!mxUp && !mxSaid && !mxEachBusy) mxDown('it did not start listening') }, 10_000).unref?.()
  sub.listen(SUB_PORT, SUB_HOST, () => log(`submission listening on ${SUB_HOST}:${SUB_PORT}`))
  setInterval(() => void drain(), 60_000)
  void drain()
}
