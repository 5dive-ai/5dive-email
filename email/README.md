# email — each agent gets its own email address

People email the agent like a colleague. The mail shows up as a chat; the agent
answers in the same thread, from its own address. 5dive hosts no mail.

Two ways to give an agent an address:

1. **A mailbox your firm already runs**: Microsoft 365 / Outlook, Google
   Workspace, or any IMAP + SMTP server. IT makes `mike@yourfirm.com`, then:
   - **Microsoft 365 / Outlook (work, school or personal Outlook.com):**
     `sudo 5dive email connect mike --address=mike@yourfirm.com --provider=microsoft`
     prints a Microsoft sign-in link. Whoever signs in to that mailbox opens it,
     signs in, and sends back the address of the empty page Microsoft shows;
     finish with the same command and `--code='<that address>'`. The 5dive app's
     email sheet does the same with one button.
     The sign-in names 5dive's Microsoft app; the token stays on this server and
     mail goes only between this server and Microsoft. Connect then logs in to
     IMAP and SMTP once and says in plain words if the firm's admin must approve
     the app or turn IMAP / Authenticated SMTP on for the mailbox.
     A firm that allows no outside app (or an offline box) uses its own app
     instead: `--client-id=<app id>`, which your IT creates once in your own
     Microsoft account ([docs/IT-GUIDE.md](docs/IT-GUIDE.md)). One app serves
     every agent's mailbox.
   - **Their OneDrive and SharePoint files, same sign-in:** with a Microsoft
     mailbox connected, `sudo 5dive email files mike on` (or the switch next to
     the mailbox in the app) asks Microsoft for one more permission and gives a
     sign-in link, finished the same way (`connect … --code=`). The agent then
     finds, reads (Word, Excel, PowerPoint, PDF as text) and saves files with
     its `files_*` tools, on demand: nothing is copied to the server, and it
     never writes over a file unless told to. SharePoint usually needs the
     company's admin to allow it once; the agent says so in plain words and
     OneDrive keeps working (`--onedrive-only` asks for OneDrive alone). A file's
     text is outside text like mail, and an outside email never makes the agent
     open the owner's files without asking. `files mike off` stops it.
   - **Google Workspace or another server:**
     `sudo 5dive email connect mike --address=mike@yourfirm.com --provider=google --task=<DIVE-N>`
     (the password comes through a one-time link, never on the command line).
2. **Your server's own mail server** (OpenAgent Mail) for a domain or subdomain
   your firm points at it, e.g. `mike@ai.yourfirm.com`:
   `sudo 5dive email server setup --domain=ai.yourfirm.com` (prints the DNS
   records for IT), then `sudo 5dive email connect mike --self-hosted`.
   Works with the internet off for mail inside the office.

Works on every setup: an agent on a Claude plan; Claude Code on your firm's own
AI server (Claude Code switches its chat channels off there, so each mail is
typed into the agent's session instead); and Codex on a ChatGPT account (the
5dive dispatcher hands each mail to the agent and emails its answer back). The
doors and checks below are the same on all three. On Codex the agent answers
mail; starting a brand-new email is Claude Code only for now.

Voicemail: a mail with an audio file (an office phone system's voicemail, a
recorded memo) reaches the agent with its transcript, heard on this server by
the local speech-to-text; the audio never leaves it.

## Safety

What is checked, on by default, per agent:

- **Is the sender real?** A From line can be faked. Mail counts as from a
  colleague, from someone on the owner's list, or from someone the agent knows
  only when the receiving server confirmed it (SPF, DKIM or DMARC: the sender's
  own domain vouches for it). A mail that cannot be confirmed waits like a
  stranger's, and the owner's card says "it may be faked". A No drops that mail
  and never blocks the real person. Your server's own mail server checks this
  itself; for a firm mailbox, Google's or Microsoft's own check is read.
  A sender can write a fake check into the mail too, so only the provider's
  own one counts. Any other mail server is not known to check senders: every
  mail waits until you name its check when you connect
  (`--trusted-authserv-id=mx.yourfirm.com`, the name on its
  Authentication-Results header; `--exchange` for your own Exchange server).
  Off: `sudo 5dive email gate mike sender off`.
- **Spam** (your server's own mail server): a spam filter running on the server
  (rspamd) puts spam in the agent's spam folder. The agent never reads it, and
  the owner gets no card for it. Off: `sudo 5dive email gate mike spam off`.
  A firm mailbox is filtered by its provider before the agent reads it.
- **Viruses** (your server's own mail server): every mail is scanned on the
  server (ClamAV) before the agent sees it. A mail with a virus is dropped, and
  the owner hears about it once a day in one line, not per mail. With no
  scanner (a server under 4 GB of memory), the agent is told the attachments
  were not scanned. Off: `sudo 5dive email gate mike virus off`.
- **Phishing**: a link that shows one site but goes to another, a look-alike of
  your own domain, or a name that hides another address is flagged to the
  agent, which then opens no links or files from it and tells the owner.
- Nothing is sent to an outside scanner. The filters' signatures update by
  themselves while the server is online, and keep working offline.

The doors, on by default:

- A first mail FROM someone unknown is held on the server. The agent does not
  see it until the owner taps Allow; No deletes it, and that sender's later mail
  is dropped too. Switch it off per agent: `sudo 5dive email gate mike inbound off`.
  For an agent whose job is mail from strangers (a hotel's guests). Every check
  above still runs, a sender that could not be confirmed still waits for the
  owner's tap, and the mail is still outside text. At most 30 new people an
  hour reach the agent; more wait their turn and go in by themselves. It can be
  set before the agent has an address (DIVE-11539).
- Notices from a site (DIVE-11539): `sudo 5dive email notices mike booking.com`.
  Mail from that site, sender confirmed, reaches the agent at once, also when it
  is marked automatic. The agent answers on the site; an email answer to it is
  refused here, because nobody reads it.
- Signing up on a site (DIVE-9887): the agent first opens a short window,
  `5dive email expect mike github.com` (30 minutes, `--minutes=` up to 120; the
  agent may run it itself, or use its expect_mail tool). A mail from that site
  or a subdomain of it, whose sender is confirmed (SPF, DKIM or DMARC), inside
  the window, skips the hold. Spam, virus and phishing checks still run first.
  The agent sees only its subject, its code and its links on that site, never
  its text. Anything else from a stranger is held as before; a public mailbox
  provider (gmail.com, outlook.com…) or a 5dive domain cannot be expected.
  When the mail's button shows that site but goes to another one (adobe.com's
  goes to adobe.io), the agent is told only the other site's name, and the owner
  gets a card: Allow hands the agent that one link, No or no answer hands over
  nothing. Any other phishing sign still sends the mail to the hold (DIVE-11485).
- A first mail TO an address that never wrote to the agent waits for the
  owner's tap (Allow / No). Switch it off: `sudo 5dive email gate mike off`.
- Neither asks about colleagues on the agent's own domain, or anyone on the
  owner's list: `sudo 5dive email allow mike pat@client.com @client.com`
  (as long as the sender is confirmed, above).
- Cards about new senders come at most once an hour; the rest wait their turn.
  Answering one sends the next at once.
- At most 50 mails a day per agent (`sudo 5dive email cap mike <n>`).
- On a 5dive.app address, a mail that bounces shuts only that address for that agent, for 7 days.
  Three bounced addresses in a day pause the agent's sending for 24 hours, and you are told.
- Mail is outside text: while the newest message is an email, the agent will
  not run root commands, pay, delete, or change settings or access until the
  owner says yes on their own channel.

Check it: `5dive email status mike`. The DNS and network steps for IT:
[docs/IT-GUIDE.md](docs/IT-GUIDE.md).

Tests (CI runs them all): `bun test tests/email.test.ts` and `bun test tests/dive8464.test.ts` (no dependencies),
`sudo env PATH="$PATH" bash tests/cli.sh`, and, with `cd email && bun install`,
`bun e2e.ts` (the whole path on one machine) and `bun e2e-microsoft.ts` (a
Microsoft 365 mailbox against stand-ins for Microsoft's sign-in, IMAP and SMTP).
