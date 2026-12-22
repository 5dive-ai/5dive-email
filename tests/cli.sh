#!/usr/bin/env bash
# DIVE-8315 — `5dive email connect|status|disconnect|gate|allow|server`, against
# a stubbed 5dive. Runs as root (connect writes another user's 0600 file and
# refuses anyone else), so: sudo bash tests/cli.sh
#
# The stub records every core call it gets, so each arm grades what connect
# ASKED core to do (channel, secret link), not just what it printed.
# Addresses are @example.com (the fixture rule); the self-hosted domain is
# example.com too.
set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/email/bin/email"
W=$(mktemp -d); GPIDS=()
trap '(( ${#GPIDS[@]} )) && kill "${GPIDS[@]}" 2>/dev/null; rm -rf "$W"' EXIT
PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [[ -n "${2:-}" ]] && sed 's/^/       /' <<<"$2"; }
ME="${SUDO_USER:-root}"
unset SUDO_UID SUDO_GID SUDO_USER   # the arms run as the owner (root, nobody called); O* arms name a caller
A=max@example.com
AU=$(tr a-z A-Z <<<"$A")

mkdir -p "$W/home/agent-max/.claude" "$W/conn" "$W/etc" "$W/spool"
cat >"$W/5dive" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "agent info") [[ "$3" == max ]] || exit 4
    printf '{"ok":true,"data":{"name":"max","type":"%s","channels":"%s"}}\n' "${STUB_TYPE:-claude}" "$(cat "$STUB_CHANNELS")" ;;
  "agent config") echo "${5#channels=}" >"$STUB_CHANNELS" ;;
  "agent list") printf '{"ok":true,"data":[%s]}\n' "$(for a in ${STUB_AGENTS:-}; do printf '{"name":"%s"}' "$a"; done | sed 's/}{/},{/g')" ;;
esac
exit 0
STUB
chmod +x "$W/5dive"
echo telegram >"$W/channels"
export STUB_LOG="$W/log" STUB_CHANNELS="$W/channels"
export EMAIL_5DIVE_BIN="$W/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_OWNER_DIR="$W/owner"
# The send check (DIVE-8347) never reaches the internet here: by default it
# meets a closed local port. Arms that need it open point it at tests/greeter.py.
# An install that gets past the check stops at once: MAIL_OPT sits under a file.
: >"$W/blocker"
# EMAIL_NO_FILTERS: setup must not apt-get rspamd/ClamAV onto the runner (DIVE-8405).
export EMAIL_NO_FILTERS=1
export EMAIL_SEND_PROBE_HOSTS="127.0.0.1:1" EMAIL_SEND_PROBE_TIMEOUT=1 EMAIL_MAIL_OPT="$W/blocker/opt"
# DIVE-9970: setup asks who holds port 25; here nobody (the runner's own port 25
# is not the box's). Its own arms are tests/dive9970.sh.
printf '#!/usr/bin/env bash\nexit 0\n' >"$W/ss"; chmod +x "$W/ss"
export EMAIL_SS="$W/ss" EMAIL_SYSTEMD_DIR="$W/systemd" EMAIL_UFW=false
CFG="$W/home/agent-max/.claude/channels/email/config.json"
run() { : >"$STUB_LOG"; OUT=$(bash "$BIN" "$@" 2>&1); RC=$?; }

echo "connect, a firm mailbox"
run connect max --address=$A --provider=google --password=hunter2
[[ $RC == 3 && "$OUT" == *"never an argument"* && ! -e "$CFG" ]] && ok "C1 a password on the command line is refused, nothing written" || bad "C1 password argv" "$RC $OUT"
run connect max --address=not-an-address --provider=google
[[ $RC == 3 ]] && ok "C2 a bad address is refused" || bad "C2 bad address" "$RC $OUT"
EMAIL_MS_DEFAULT_APP="" run connect max --address=$A --provider=microsoft
[[ $RC == 2 && "$OUT" == *"your firm's own Microsoft app"* && "$OUT" == *"IT-GUIDE"* && ! -e "$CFG" ]] && ok "C2b Microsoft 365 without the firm's app id: says IT creates the app, nothing written" || bad "C2b microsoft" "$RC $OUT"
run connect max --address=$A --provider=google
[[ $RC == 6 && "$OUT" == *"secret write EMAIL_PASSWORD --connector=email-max"* && ! -e "$CFG" ]] && ok "C3 no password on the box yet: refused with the secret-write line" || bad "C3 no secret" "$RC $OUT"
run connect max --address=$A --provider=google --task=DIVE-1
[[ $RC == 6 ]] && grep -qE '^task need DIVE-1 --type=secret --secret-key=EMAIL_PASSWORD --connector=email-max ' "$W/log" \
  && ok "C3b --task opens a one-time secret link for EMAIL_PASSWORD" || bad "C3b secret link" "$RC $OUT $(cat "$W/log")"
printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-max.env"
run connect max --address=$AU --provider=google --name=Max
[[ $RC == 0 && "$(stat -c '%a %U' "$CFG")" == "600 $ME" \
   && "$(jq -c '[.address,.mode,.imap.host,.imap.port,.imap.secure,.smtp.host,.smtp.port,.smtp.secure,.smtp.pass]' "$CFG")" == "[\"$A\",\"imap\",\"imap.gmail.com\",993,true,\"smtp.gmail.com\",465,true,\"app-pw-1\"]" \
   && "$(cat "$W/channels")" == "telegram,email" ]] \
  && ok "C4 connect writes the agent's 0600 config (google preset, address lower-cased) and turns the channel on" || bad "C4 connect" "$RC $OUT $(cat "$CFG" 2>/dev/null)"
# Core adds the channel to the box's allowlist from the manifest when channels=email is set.
! grep -q 'managed-settings' "$BIN" && grep -q '^agent config max set channels=telegram,email$' "$W/log" \
  && ok "A1 the channel goes on through core (which allowlists it); the plugin edits no box file" || bad "A1 via core" "$(cat "$W/log")"
[[ "$OUT" != *app-pw-1* ]] && ! grep -q app-pw-1 "$W/log" && ok "C4b the password is never printed or passed to core" || bad "C4b password leak"
# DIVE-10628: C4 ran on a home with no channels/ yet (a new hire). Every dir on
# the way is the seat's, or its app chat (channels/dashboard) can never start.
CH="$W/home/agent-max/.claude/channels"
[[ "$(stat -c '%a %U' "$CH")" == "700 $ME" && "$(stat -c '%a %U' "$CH/email")" == "700 $ME" && "$(stat -c %U "$(dirname "$CH")")" == "$ME" ]] \
  && ok "C4c the leading dirs a new hire did not have yet (channels/) are the seat's, not root's" || bad "C4c leading dirs" "$(stat -c '%n %a %U' "$(dirname "$CH")" "$CH" "$CH/email")"
chown root:root "$CH"; chmod 755 "$CH"
run connect max --address=$A --provider=google --name=Max
[[ $RC == 0 && "$(stat -c %U "$CH")" == "$ME" ]] && ok "C4d a channels/ an older run left root's is handed back to the seat" || bad "C4d root channels/" "$RC $OUT $(stat -c '%a %U' "$CH")"
mv "$CH" "$CH.real"; ln -s "$CH.real" "$CH"
run connect max --address=$A --provider=google --name=Max
[[ $RC == 3 && "$OUT" == *symlink* ]] && ok "C4e a symlink on the way is refused, root writes nothing through it" || bad "C4e symlink" "$RC $OUT"
rm -f "$CH"; mv "$CH.real" "$CH"

echo "agent types (DIVE-8464)"
STUB_TYPE=codex run connect max --address=$A --provider=google
[[ $RC == 0 && "$OUT" == *"now reads and answers $A"* && -s "$CFG" ]] && ok "H1 a Codex agent connects like a Claude one" || bad "H1 codex" "$RC $OUT"
STUB_TYPE=grok run connect max --address=$A --provider=google
[[ $RC == 3 && "$OUT" == *"Claude Code and Codex agents"* && -z "$(grep -vE '^(agent info|people knock store max --channel=email$)' "$W/log")" ]] && ok "H2 any other agent type is refused before anything is asked of core" || bad "H2 grok" "$RC $OUT"

echo "the owner's switches"
run gate max off
[[ $RC == 0 && "$(jq -r .approve_new "$CFG")" == false ]] && ok "G1 gate off writes approve_new:false" || bad "G1 gate off" "$RC $OUT"
run cap max 7
run connect max --provider=google
[[ "$(jq -c '[.approve_new,.daily_cap,.address]' "$CFG")" == "[false,7,\"$A\"]" ]] && ok "G2 a re-run of connect keeps the owner's gate, cap and address" || bad "G2 keep" "$(cat "$CFG")"
run gate max on
[[ "$(jq -r .approve_new "$CFG")" == true ]] && ok "G3 gate on again" || bad "G3 gate on"
run gate max inbound off
[[ $RC == 0 && "$(jq -c '[.approve_inbound,.approve_new]' "$CFG")" == '[false,true]' ]] && ok "G4 gate inbound off writes approve_inbound:false and leaves the send gate" || bad "G4 inbound off" "$RC $OUT $(cat "$CFG")"
run gate max sideways off
[[ $RC == 2 ]] && ok "G4b an unknown gate is refused" || bad "G4b unknown gate" "$RC $OUT"
B=$(printf 'bob@%s' example.com)
run allow max "$(tr a-z A-Z <<<"$B")" @Example.org
[[ $RC == 0 && "$(jq -c '.allowed' "$CFG")" == "[\"@example.org\",\"$B\"]" ]] && ok "G5 allow adds an address and a whole @domain, lower-cased" || bad "G5 allow" "$RC $OUT $(cat "$CFG")"
run allow max not-an-address
[[ $RC == 3 && "$(jq -c '.allowed | length' "$CFG")" == 2 ]] && ok "G5b a bad address is refused, the list unchanged" || bad "G5b bad allow" "$RC $OUT"
run connect max --provider=google
[[ "$(jq -c '[.approve_inbound,(.allowed|length)]' "$CFG")" == '[false,2]' ]] && ok "G6 a re-run of connect keeps the inbound switch and the list" || bad "G6 keep" "$(cat "$CFG")"
run allow max @example.org --remove
[[ $RC == 0 && "$(jq -c '.allowed' "$CFG")" == "[\"$B\"]" ]] && ok "G7 allow --remove takes one off" || bad "G7 remove" "$RC $OUT $(cat "$CFG")"

echo "  DIVE-9887: expecting mail from a site"
EXP="$(dirname "$CFG")/expect.json"
rm -f "$EXP"
run expect max Example.org --minutes=45
W1=$(jq -r '.windows[0] | [.domain, ((.until|fromdateiso8601) - (.opened|fromdateiso8601))] | @tsv' "$EXP" 2>/dev/null)
[[ $RC == 0 && "$W1" == "example.org	2700" && "$OUT" == *"expecting mail from example.org"* && "$(stat -c %a "$EXP")" == 600 && "$(stat -c %U "$EXP")" == "$(stat -c %U "$CFG")" ]] \
  && ok "X1 expect opens a 45-minute window on the site's domain, the agent's own 0600 file" || bad "X1 expect" "$RC $OUT $(cat "$EXP" 2>/dev/null)"
run expect max example.org
[[ $RC == 0 && "$(jq '.windows | length' "$EXP")" == 1 && "$(jq -r '.windows[0] | ((.until|fromdateiso8601) - (.opened|fromdateiso8601))' "$EXP")" == 1800 ]] \
  && ok "X2 the same site again re-opens its one window (default 30 minutes), no duplicate" || bad "X2 reopen" "$RC $OUT $(cat "$EXP")"
run expect max outlook.com;       R1="$RC $OUT"
run expect max mail.great-flint.5dive.app; R2="$RC $OUT"
run expect max co.uk;             R3="$RC $OUT"
run expect max example.org --minutes=121; R4="$RC $OUT"
run expect max example.org --minutes=0;   R5="$RC $OUT"
[[ "$R1" == 3*"public mailbox provider"* && "$R2" == 3*"5dive's own domain"* && "$R3" == 3*"country ending"* &&  "$R4" == 3*"1 to 120"* && "$R5" == 3*"1 to 120"* && "$(jq '.windows | length' "$EXP")" == 1 ]] \
  && ok "X3 refused: a public mailbox provider, a 5dive domain, a bare country ending, 0 or over 120 minutes; nothing added" || bad "X3 refusals" "$R1 | $R2 | $R3 | $R4 | $R5"
for d in a b c d; do run expect max "$d.example.net"; done
run expect max e.example.net
[[ $RC == 3 && "$OUT" == *"5 windows are open already"* && "$(jq '.windows | length' "$EXP")" == 5 ]] && ok "X4 at most 5 windows open at once" || bad "X4 cap" "$RC $OUT"
jq '.windows |= map(if .domain == "example.org" then .until = "2000-01-01T00:00:00Z" else . end)' "$EXP" >"$EXP.t" && mv "$EXP.t" "$EXP"
run expect max e.example.net
[[ $RC == 0 && "$(jq -c '[.windows[].domain] | index("example.org")' "$EXP")" == null && "$(jq '.windows | length' "$EXP")" == 5 ]] && ok "X5 a closed window is swept, freeing its place" || bad "X5 sweep" "$RC $OUT $(cat "$EXP")"
rm -f "$EXP"
OUT=$(EMAIL_AGENT_USER=agent-someone-else bash "$BIN" expect max example.org 2>&1); RC=$?
[[ $RC == 0 ]] && ok "X6 root may open a window for any agent" || bad "X6 root" "$RC $OUT"
rm -f "$EXP"
run gate max inbound on
run gate max sender off
[[ $RC == 0 && "$(jq -r .check_sender "$CFG")" == false && "$OUT" == *"faked colleague"* ]] && ok "G8 gate sender off writes check_sender:false and says what it opens" || bad "G8 sender off" "$RC $OUT"
run gate max spam off
[[ $RC == 3 && "$OUT" == *"provider filters spam itself"* ]] && ok "G9 spam gate on a firm mailbox is refused: the provider filters" || bad "G9 spam on imap" "$RC $OUT"
# DIVE-8405 iteration 2: an unknown mail server's sender check is believed only under the name the owner gives.
run gate max sender on
run connect max --address=$A --imap-host=mail.example.com --smtp-host=mail.example.com
[[ $RC == 0 && "$OUT" == *"not known to confirm senders"* && "$(jq -r '.trusted_authserv_id // "none"' "$CFG")" == none ]] \
  && ok "G14 an unknown mail server: connect says every mail waits until its sender check is named" || bad "G14 unknown server" "$RC $OUT"
run connect max --address=$A --imap-host=mail.example.com --smtp-host=mail.example.com --trusted-authserv-id=MX.Example.com --exchange
[[ $RC == 0 && "$OUT" != *"not known to confirm senders"* && "$(jq -c '[.trusted_authserv_id,.exchange]' "$CFG")" == '["mx.example.com",true]' ]] \
  && ok "G15 --trusted-authserv-id and --exchange are written (lower-cased) and the warning goes" || bad "G15 trusted id" "$RC $OUT $(cat "$CFG")"
run connect max --address=$A --imap-host=mail.example.com --smtp-host=mail.example.com
[[ $RC == 0 && "$(jq -c '[.trusted_authserv_id,.exchange]' "$CFG")" == '["mx.example.com",true]' ]] && ok "G15b a re-run of connect keeps them" || bad "G15b keep" "$(cat "$CFG")"
run connect max --address=$A --imap-host=mail.example.com --smtp-host=mail.example.com '--trusted-authserv-id=mx.example.com;x'
[[ $RC == 3 && "$(jq -r .trusted_authserv_id "$CFG")" == mx.example.com ]] && ok "G16 a bad server name is refused, nothing changed" || bad "G16 bad id" "$RC $OUT"
# DIVE-8409: status --json names whether the server's sender check is believed, so the app can say "every mail waits".
sv() { FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1 | jq -r '.data.sender_server'; }
SV1=$(sv)
jq '.trusted_authserv_id = null | .exchange = null' "$CFG" >"$W/c" && cat "$W/c" >"$CFG"; SV2=$(sv)
OUT=$(bash "$BIN" status max 2>&1); SV2T=$OUT
jq '.exchange = true' "$CFG" >"$W/c" && cat "$W/c" >"$CFG"; SV3=$(sv)
jq '.exchange = null | .imap.host = "Outlook.Office365.com"' "$CFG" >"$W/c" && cat "$W/c" >"$CFG"; SV4=$(sv)
jq '.imap.host = "imap.gmail.com"' "$CFG" >"$W/c" && cat "$W/c" >"$CFG"; SV5=$(sv)
[[ "$SV1 $SV2 $SV3 $SV4 $SV5" == "known unknown exchange known known" ]] \
  && ok "G17 status --json sender_server: named check known, unknown server unknown, --exchange exchange, M365/Gmail known" || bad "G17 sender_server" "$SV1 $SV2 $SV3 $SV4 $SV5"
[[ "$SV2T" == *"EVERY mail waits for your tap"*"gate max sender off"* ]] && ok "G17b status says every mail waits on an unknown server, and the way out" || bad "G17b status words" "$SV2T"
run gate max sender off   # S2c reads it back after a self-hosted connect
[[ "$(sv)" == known && "$(bash "$BIN" status max 2>&1)" != *"EVERY mail waits"* ]] && ok "G17c sender check off: no waiting warning" || bad "G17c" "$(bash "$BIN" status max 2>&1)"

echo "the Resend preset (optional; direct sending stays the default)"
run server setup --domain=example.com --relay=resend
[[ $RC == 6 && "$OUT" == *"Resend API key"* && "$OUT" == *"--connector=email-relay"* && ! -e "$W/etc/server.json" ]] \
  && ok "R1 --relay=resend without a key: refused, naming the key and the one-time link, nothing written" || bad "R1 resend no key" "$RC $OUT"
run server setup --domain=example.com --relay=resend --task=DIVE-1
[[ $RC == 6 ]] && grep -q '^task need DIVE-1 --type=secret --secret-key=EMAIL_RELAY_PASSWORD --connector=email-relay --ask=.*through Resend' "$W/log" \
  && ok "R2 --task opens the one-time link for the Resend API key" || bad "R2 resend link" "$RC $OUT $(cat "$W/log")"
run server setup --domain=example.com --relay=resend --relay-host=smtp.example.com
[[ $RC == 2 ]] && ok "R3 --relay=resend with --relay-host is refused (the preset fills it in)" || bad "R3 both" "$RC $OUT"
run server setup --domain=example.com --relay=postmark
[[ $RC == 2 && "$OUT" == *"--relay-host"* ]] && ok "R4 an unknown preset is refused, pointing at --relay-host" || bad "R4 unknown preset" "$RC $OUT"

echo "5dive's own domains are refused (DIVE-9825)"
for d in wavy-bloom.5dive.com 5dive.com x.5dive.ai 5dive.app WAVY-BLOOM.5dive.COM; do
  run server setup --domain=$d --relay=resend
  [[ $RC == 3 && "$OUT" == *"${d,,} is 5dive's own domain, so mail from it is refused. Connect your own mailbox (Gmail or Outlook) or your firm's domain."* && ! -e "$W/etc/server.json" ]] \
    && ok "O1 setup --domain=$d is refused in plain words, nothing written" || bad "O1 ours $d" "$RC $OUT"
done
run server setup --domain=not5dive.com --relay=resend
[[ $RC == 6 ]] && ok "O2 a look-alike (not5dive.com) is not ours: setup goes on" || bad "O2 lookalike" "$RC $OUT"
# DIVE-9864: the one exception is the box's own <name>.5dive.app, signed by 5dive (--5dive-app).
printf 'NAME=great-flint.5dive.app\n' >"$W/app-name"; printf 'https://api.example.com\n' >"$W/api-base"; printf 'CONNECTORD_TOKEN=t\n' >"$W/conn.env"
EMAIL_APP_NAME_FILE="$W/app-name" EMAIL_API_BASE_FILE="$W/api-base" EMAIL_CONNECTORD_ENV="$W/conn.env" run server setup --5dive-app
[[ $RC != 3 && "$OUT" != *"5dive's own domain"* ]] && ok "O3 setup --5dive-app on great-flint.5dive.app goes past the 5dive-domain refusal" || bad "O3 5dive-app" "$RC $OUT"
run server setup --domain=great-flint.5dive.app --relay=resend
[[ $RC == 3 && "$OUT" == *"great-flint.5dive.app is 5dive's own domain"* ]] && ok "O4 the same name as a plain --domain (no 5dive signing) is still refused" || bad "O4 plain app" "$RC $OUT"
rm -f "$W/etc/server.json"

echo "a cloud box: no app-name file, no api-base file (DIVE-9924)"
# A stub curl: records the call, answers what $CURL_ANSWER says (or fails when it is "down").
printf '#!/usr/bin/env bash\necho "$*" >>"%s"\n[[ "$CURL_ANSWER" == down ]] && exit 7\nprintf "%%s" "$CURL_ANSWER"\n' "$W/curl.log" >"$W/curl"; chmod +x "$W/curl"
cloud() { EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/none/app-name" EMAIL_API_BASE_FILE="$W/none/api-base" EMAIL_CONNECTORD_ENV="$W/conn.env" "$@"; }
: >"$W/curl.log"
CURL_ANSWER='{"domain":"great-flint.5dive.app","sending":"ok"}' cloud run server setup --5dive-app
[[ $RC != 2 && $RC != 4 && "$OUT" == *"Installing OpenAgent Mail"* ]] \
  && grep -qF -- "-H authorization: Bearer t https://api.5dive.com/server/mail" "$W/curl.log" \
  && ok "N1 setup --5dive-app with neither file: asks 5dive's API (the default) for the name, as the box, and goes on to install" || bad "N1 cloud setup" "$RC $OUT $(cat "$W/curl.log")"
CURL_ANSWER='{"domain":null,"sending":"no_name"}' cloud run server setup --5dive-app
[[ $RC == 4 && "$OUT" == *"this server has no mail address name yet"* && ! -e "$W/etc/server.json" ]] && ok "N2 5dive gives no name: exit 4 in words, never a silent exit 2" || bad "N2 no name" "$RC $OUT"
CURL_ANSWER=down cloud run server setup --5dive-app
[[ $RC == 4 && "$OUT" == *"no mail address name yet"* ]] && ok "N3 the API does not answer and no name file: the same plain refusal" || bad "N3 api down" "$RC $OUT"
CURL_ANSWER=down EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/app-name" EMAIL_API_BASE_FILE="$W/none/api-base" EMAIL_CONNECTORD_ENV="$W/conn.env" run server setup --5dive-app
[[ $RC != 2 && $RC != 4 && "$OUT" == *"Installing OpenAgent Mail"* ]] && ok "N4 a self-hosted box's name file still works when the API is down" || bad "N4 name file" "$RC $OUT"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' EMAIL_CURL="$W/curl" EMAIL_API_BASE_FILE="$W/none/api-base" EMAIL_CONNECTORD_ENV="$W/none/conn.env" run server setup --5dive-app
[[ $RC == 4 && "$OUT" == *"not linked to its account"* && "$OUT" != *5dive* ]] && ok "N5 no box token: not linked, in words that name no platform" || bad "N5 no token" "$RC $OUT"
# DIVE-11025: the box asks the API with box-api.env's key (next to connectord.env); the
# connectord.env key only while box-api.env is absent or empty; unreadable gives none at all.
mkdir -p "$W/bx"; printf 'CONNECTORD_TOKEN=dash\n' >"$W/bx/connectord.env"
bx() { rm -f "$W/etc/server.json"; : >"$W/curl.log"; CURL_ANSWER='{"domain":"great-flint.5dive.app","sending":"ok"}' EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/none/app-name" EMAIL_API_BASE_FILE="$W/none/api-base" EMAIL_CONNECTORD_ENV="$W/bx/connectord.env" run server setup --5dive-app; CL=$(cat "$W/curl.log"); }
printf 'BOX_API_TOKEN=boxkey\n' >"$W/bx/box-api.env"; bx
[[ $RC != 2 && $RC != 4 && "$CL" == *"Bearer boxkey "* && "$CL" != *"Bearer dash"* ]] \
  && ok "K1 box-api.env there: the API is asked with its key, never the connectord.env one" || bad "K1 box key" "$RC $OUT $CL"
: >"$W/bx/box-api.env"; bx
[[ $RC != 2 && $RC != 4 && "$CL" == *"Bearer dash "* ]] && ok "K2 box-api.env empty: the connectord.env key, as before" || bad "K2 empty box key" "$RC $OUT $CL"
rm -f "$W/bx/box-api.env"; bx
[[ $RC != 2 && $RC != 4 && "$CL" == *"Bearer dash "* ]] && ok "K3 no box-api.env: the connectord.env key, as before" || bad "K3 no box key" "$RC $OUT $CL"
# K4 as an agent (uid 65534): box-api.env root-only, connectord.env readable to it.
KX=$(mktemp -d); chmod 755 "$KX"; install -m 755 "$BIN" "$KX/email"
printf 'BOX_API_TOKEN=boxkey\n' >"$KX/box-api.env"; chmod 600 "$KX/box-api.env"; printf 'CONNECTORD_TOKEN=dash\n' >"$KX/connectord.env"; chmod 644 "$KX/connectord.env"
kx() { OUT=$(cd / && env -i PATH="$PATH" HOME=/ EMAIL_CONNECTORD_ENV="$KX/connectord.env" setpriv --reuid=65534 --regid=65534 --clear-groups bash -c 'source "$1"; _box_api_key' _ "$KX/email" 2>&1); RC=$?; }
kx
[[ $RC != 0 && "$OUT" != *dash* && "$OUT" != *boxkey* ]] && ok "K4 box-api.env there but unreadable: no key at all, never the connectord.env one" || bad "K4 unreadable box key" "$RC $OUT"
rm -f "$KX/box-api.env"; kx
[[ $RC == 0 && "$OUT" == dash ]] && ok "K5 the same agent with no box-api.env reads the connectord.env key (K4 is the file, not the agent)" || bad "K5 control" "$RC $OUT"
rm -rf "$KX" "$W/bx/box-api.env" "$W/etc/server.json"
# Partner mail: a partner's box is named under the partner's mail domain, by the API only.
rm -f "$W/etc/server.json"
CURL_ANSWER='{"domain":"calm-lake.mail.example","sending":"ok"}' cloud run server setup --5dive-app
[[ $RC != 2 && $RC != 4 && "$OUT" == *"Installing OpenAgent Mail"* && "$OUT" != *"no mail address name"* ]] \
  && ok "Q1 the API names a partner box <name>.mail.example: setup takes it and goes on to install" || bad "Q1 partner domain" "$RC $OUT"
[[ "$OUT" != *5dive.app* ]] && ok "Q2 the partner box's setup words never name 5dive.app" || bad "Q2 words" "$OUT"
rm -f "$W/etc/server.json"
for d in wavy-bloom.5dive.com x.5dive.ai mail.example '-x.mail.example' 'a.b..me'; do
  CURL_ANSWER="{\"domain\":\"$d\"}" cloud run server setup --5dive-app
  [[ $RC == 4 && "$OUT" == *"no mail address name yet"* && ! -e "$W/etc/server.json" ]] && ok "Q3 the API's '$d' is refused (5dive's other domains, a bare domain, a bad name)" || bad "Q3 $d" "$RC $OUT"
done
printf 'NAME=calm-lake.mail.example\n' >"$W/app-name2"
CURL_ANSWER=down EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/app-name2" EMAIL_API_BASE_FILE="$W/none/api-base" EMAIL_CONNECTORD_ENV="$W/conn.env" run server setup --5dive-app
[[ $RC == 4 && ! -e "$W/etc/server.json" ]] && ok "Q4 a partner name from the name file (not the API) is refused" || bad "Q4 name file" "$RC $OUT"
run server setup --domain=example.com --if-needed
[[ $RC == 2 && "$OUT" == *"--if-needed goes with --5dive-app"* ]] && ok "N6 --if-needed alone is refused" || bad "N6 if-needed alone" "$RC $OUT"
rm -f "$W/etc/server.json"

echo "can this box send? (port 25 out, DIVE-8347)"
greeter() {  # <name> <greeting>: start a fake mail server, its port in $GPORT
  local d="$W/g-$1"; mkdir -p "$d"
  python3 "$ROOT/tests/greeter.py" "$2" "$d/port" "$d/log" >/dev/null 2>&1 & GPIDS+=($!)
  local _i; for _i in $(seq 50); do [[ -s "$d/port" ]] && break; sleep 0.1; done
  GPORT=$(cat "$d/port"); : >"$d/log"
}
greeter open "220 mx.example.com ESMTP"; OPEN=127.0.0.1:$GPORT
greeter refuse "554 no service"; REFUSE=127.0.0.1:$GPORT
greeter silent silent; SILENT=127.0.0.1:$GPORT
SHUT=127.0.0.1:1
EMAIL_SEND_PROBE_HOSTS=$OPEN run server check
[[ $RC == 0 && "$OUT" == *"can send mail itself"* ]] && ok "P1 open: server check says this box can send" || bad "P1 check open" "$RC $OUT"
[[ "$(tr -d '\r' <"$W/g-open/log")" == "QUIT" ]] && ok "P1b the check only says QUIT: no HELO, no MAIL FROM, no mail" || bad "P1b probe sent more" "$(cat -A "$W/g-open/log")"
EMAIL_SEND_PROBE_HOSTS=$SHUT run server check
[[ $RC == 10 && "$OUT" == *"blocks sending mail"* && "$OUT" == *"--relay=resend"* && "$OUT" == *"--provider=google|other"* ]] \
  && ok "P2 shut: server check says the host blocks sending, offers Resend and the firm's mailbox" || bad "P2 check shut" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS="$REFUSE $SILENT" run server check
[[ $RC == 10 ]] && ok "P3 a server that answers 554, or never greets, is not an open port 25" || bad "P3 not 220" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS=$SHUT run server setup --domain=example.com
[[ $RC == 10 && "$OUT" == *"blocks sending mail"* && "$OUT" == *"--domain=example.com --relay=resend"* && "$OUT" != *"Installing"* \
   && ! -e "$W/etc/server.json" && ! -e "$W/etc/dkim.key" ]] \
  && ok "P4 shut: setup with no relay refuses, names the routes with the domain filled in, writes nothing" || bad "P4 setup shut" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS="$SHUT $OPEN" run server setup --domain=example.com
[[ "$OUT" != *"blocks sending"* && "$OUT" == *"Installing OpenAgent Mail"* ]] \
  && ok "P5 open (second provider answers): setup goes on to install, sending direct as today" || bad "P5 setup open" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS=nowhere.invalid:25 run server setup --domain=example.com
[[ "$OUT" == *"could not check sending"* && "$OUT" == *"Installing OpenAgent Mail"* ]] \
  && ok "P6 no DNS: a warning, not a false 'blocked'; setup goes on" || bad "P6 no dns" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS=$SHUT run server setup --domain=example.com --relay=resend
[[ $RC == 6 && "$OUT" != *"Checking this server can send"* ]] && ok "P7 a relay named: no port 25 check (the relay sends)" || bad "P7 relay skips" "$RC $OUT"
: >"$FIVE_LOCAL_ONLY_FILE"
EMAIL_SEND_PROBE_HOSTS=$SHUT run server check
[[ $RC == 0 && "$OUT" == *"offline"* ]] && ok "P8 local-only: mail stays in the office, nothing to check" || bad "P8 offline" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS=$SHUT run server setup --domain=example.com
[[ "$OUT" != *"blocks sending"* && "$OUT" == *"Installing OpenAgent Mail"* ]] && ok "P8b local-only: setup does not probe the internet" || bad "P8b offline setup" "$RC $OUT"
rm -f "$FIVE_LOCAL_ONLY_FILE"

echo "owner-only settings (DIVE-11276)"
# A copy that reads its account list and cgroup from files here.
printf 'root:x:0:0::/root:/bin/bash\nclaude:x:7000:7000::/home/claude:/bin/bash\nagent-max:x:7001:7001::/home/agent-max:/bin/bash\npat:x:7002:7002::/home/pat:/bin/bash\n' >"$W/passwd"
mkdir -p "$W/oo"; cp -r "$ROOT/email" "$W/oo/"; OB="$W/oo/email/bin/email"
sed -i "s#^CGROUP_FILE=/proc/self/cgroup PASSWD_FILE=/etc/passwd #CGROUP_FILE=$W/cgroup PASSWD_FILE=$W/passwd #" "$OB"
grep -q "^CGROUP_FILE=$W/cgroup" "$OB" || bad "OO0 the harness copy did not take its files"
cg() { printf '0::%s\n' "$1" >"$W/cgroup"; }
as() { local u="$1"; shift; : >"$STUB_LOG"; OUT=$(SUDO_UID="$u" bash "$OB" "$@" 2>&1); RC=$?; }
cp "$CFG" "$W/oo/cfg.before"; cp "$W/conn/email-max.env" "$W/oo/env.before"
SEAT_CG='/system.slice/system-5dive\x2dagent.slice/5dive-agent@max.service'
cg "$SEAT_CG"
run connect max --address=$A --provider=google
run gate max on; run gate max inbound on; run gate max sender on; run cap max 7
B4=$(cat "$CFG"); BAD=""
for v in "gate max off" "gate max send off" "gate max inbound off" "gate max sender off" "allow max @example.org" "allow max $B" "cap max 8" "cap max 0009" "disconnect max" \
         "connect max --address=$A --provider=google --trusted-authserv-id=mx.example.org" "connect max --address=$A --provider=google --exchange"; do
  for u in 7001 7000; do
    # shellcheck disable=SC2086
    as $u $v
    [[ $RC == 10 && "$OUT" == *"only the owner can"*"5dive app"* && "$(cat "$CFG")" == "$B4" && -z "$(grep -vE '^(agent info|people knock store max --channel=email$)' "$W/log")" ]] || BAD+="$u $v -> $RC $OUT"$'\n'
  done
done
[[ -z "$BAD" ]] && ok "OO1 the owner's settings are the owner's: refused, the file unchanged, nothing restarted" || bad "OO1 seat refused" "$BAD"
OUT=$(SUDO_UID=7001 EMAIL_SEAT=owner CGROUP_FILE="$W/none" PASSWD_FILE=/dev/null bash "$OB" gate max off 2>&1); RC=$?
[[ $RC == 10 && "$(cat "$CFG")" == "$B4" ]] && ok "OO2 the same with a changed environment" || bad "OO2 env" "$RC $OUT"
as 7001 gate max inbound on; R1=$RC; as 7001 allow max @example.org --remove; R2=$RC; as 7001 cap max 5; R3=$RC
[[ "$R1 $R2 $R3 $(jq -r .daily_cap "$CFG")" == "0 0 0 5" ]] && ok "OO3 tightening stays open to an agent (gate on, allow --remove, a lower limit)" || bad "OO3 tighten" "$R1 $R2 $R3 $(cat "$CFG")"
as 7001 connect max --provider=google
[[ $RC == 0 && "$(jq -c '[.daily_cap,.approve_new,.approve_inbound,.check_sender]' "$CFG")" == '[5,true,true,true]' ]] && ok "OO4 an agent's connect still works and keeps the owner's settings" || bad "OO4 seat connect" "$RC $OUT $(cat "$CFG")"
for c in /system.slice/shelld.service /user.slice/user-7000.slice/session-3.scope '/system.slice/system-5dive\x2dlocal\x2dpanel.slice/5dive-local-panel@1.service'; do
  cg "$c"; as 7000 gate max off; R1="$RC $(jq -r .approve_new "$CFG")"; as 7000 cap max 60; R2="$RC $(jq -r .daily_cap "$CFG")"; as 7000 allow max @example.org; R3="$RC $(jq -c '.allowed | index("@example.org") != null' "$CFG")"
  [[ "$R1|$R2|$R3" == '0 false|0 60|0 true' ]] && ok "OO5 the owner through $c: all three still work" || bad "OO5 $c" "$R1|$R2|$R3 $OUT"
  run gate max on; run cap max 5; run allow max @example.org --remove
done
cg "/user.slice/user-7000.slice/user@7000.service/app.slice/session-x.scope"; as 7000 gate max off
[[ $RC == 10 ]] && ok "OO6 only a real login session is the owner's" || bad "OO6 forged scope" "$RC $OUT"
cg "$SEAT_CG"; as 7002 gate max off
[[ $RC == 0 ]] && ok "OO7 a person's own account with sudo is the owner's side" || bad "OO7 person" "$RC $OUT"
run gate max on; run cap max 50; as 7001 disconnect max
[[ $RC == 0 && ! -e "$CFG" ]] && ok "OO8 an agent may disconnect an address on the usual limit" || bad "OO8 disconnect" "$RC $OUT"
cp "$W/oo/env.before" "$W/conn/email-max.env"
run connect max --address=$A --provider=google
sed 's/^  local seat; seat=\$(_caller_seat)$/  local seat=""/' "$OB" >"$OB.m"
OUT=$(SUDO_UID=7001 bash "$OB.m" gate max off 2>&1); RC=$?
[[ $RC == 0 && "$(jq -r .approve_new "$CFG")" == false ]] && ok "OO9 mutant: without the check OO1 goes red" || bad "OO9 mutant" "$RC $OUT"
install -o "$ME" -m 600 "$W/oo/cfg.before" "$CFG"   # the arms below go on from where they were

echo "local-only"
: >"$FIVE_LOCAL_ONLY_FILE"
run connect max --address=$A --provider=google
[[ $RC == 10 && "$OUT" == *"local-only allow email"* ]] && ok "L1 offline: a cloud mailbox is refused, naming the IT switch" || bad "L1 offline cloud" "$RC $OUT"
run connect max --address=$A --imap-host=localhost --smtp-host=localhost
[[ $RC == 0 && "$(jq -r .imap.host "$CFG")" == localhost ]] && ok "L2 offline: a mail server on the office network (here: this box) is allowed" || bad "L2 offline LAN" "$RC $OUT"
echo email >"$W/local-only.allow"
run connect max --address=$A --provider=google
[[ $RC == 0 ]] && ok "L3 IT opened email: the cloud mailbox connects" || bad "L3 allow email" "$RC $OUT"
rm -f "$FIVE_LOCAL_ONLY_FILE" "$W/local-only.allow"

echo "self-hosted"
run connect max --self-hosted
[[ $RC == 4 && "$OUT" == *"server setup --domain="* ]] && ok "S1 no mail server yet: says how to set one up" || bad "S1 no server" "$RC $OUT"
echo '{"domain":"example.com","agents":{}}' >"$W/etc/server.json"
run connect max --self-hosted
PW=$(jq -r .smtp.pass "$CFG"); H=$(printf '%s' "$PW" | sha256sum | cut -d' ' -f1)
[[ $RC == 0 && "$(jq -c '[.address,.mode,.smtp.host,.smtp.port,.approve_new]' "$CFG")" == "[\"$A\",\"local\",\"127.0.0.1\",587,true]" \
   && ${#PW} -ge 24 && "$(jq -r .agents.max.pass_sha256 "$W/etc/server.json")" == "$H" \
   && "$(jq -r .agents.max.maildir "$W/etc/server.json")" == "$W/spool/boxes/max" && -d "$W/spool/boxes/max/new" ]] \
  && ok "S2 self-hosted: max@<domain>, a fresh password whose hash is on the server, its own maildir" || bad "S2 self-hosted" "$RC $OUT $(cat "$CFG")"
[[ "$OUT" != *"$PW"* ]] && ok "S2b the new password is never printed" || bad "S2b printed"
[[ "$(jq -r .check_sender "$CFG")" == false ]] && ok "S2c connect keeps the sender-check switch" || bad "S2c keep check_sender" "$(cat "$CFG")"
run gate max sender on
run gate max spam off
[[ $RC == 0 && "$(jq -c '.agents.max | [.spam, .virus]' "$W/etc/server.json")" == '[false,null]' ]] && ok "G10 gate spam off: the server skips spam filtering for max only" || bad "G10 spam off" "$RC $OUT $(cat "$W/etc/server.json")"
run gate max virus off
OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
[[ "$(jq -c '.data | [.sender_check,.spam_filter,.virus_scan,.sender_server]' <<<"$OUT")" == '["on","off","off","own"]' ]] && ok "G11 status --json carries the sender check and both filters" || bad "G11 status filters" "$OUT"
run gate max spam on; run gate max virus on
[[ "$(jq -c '.agents.max | [.spam, .virus]' "$W/etc/server.json")" == '[true,true]' ]] && ok "G12 gate spam/virus on again" || bad "G12 on" "$(cat "$W/etc/server.json")"
OUT=$(bash "$BIN" status max 2>&1)
[[ "$OUT" == *"sender:     checked"* && "$OUT" == *"viruses:    a mail with a virus is dropped"* ]] && ok "G13 status says what is checked, in plain words" || bad "G13 status words" "$OUT"

EMAIL_SEND_PROBE_HOSTS=$SHUT run server status
[[ "$OUT" == *"sending:    BLOCKED"*"--relay=resend"* ]] && ok "P9 server status shows sending BLOCKED and the fix" || bad "P9 status shut" "$RC $OUT"
# DIVE-9825: "ok" only when the box's DKIM key is in the DNS too (the server refuses outside mail until then).
openssl genrsa -out "$W/etc/dkim.key" 2048 2>/dev/null
jq --arg k "$W/etc/dkim.key" '.dkim = {selector:"oa1", key:$k}' "$W/etc/server.json" >"$W/s" && cat "$W/s" >"$W/etc/server.json"
PUB=$(openssl rsa -in "$W/etc/dkim.key" -pubout 2>/dev/null | grep -v '^-----' | tr -d '\n')
cat >"$W/dig" <<'DIG'
#!/usr/bin/env bash
echo "$*" >>"$DIG_LOG"; [[ -s "$DIG_TXT" ]] && cat "$DIG_TXT"; exit 0
DIG
chmod +x "$W/dig"; export EMAIL_DIG="$W/dig" DIG_LOG="$W/dig.log" DIG_TXT="$W/dig.txt"
# As DNS hands it back: split in 255-byte strings.
printf '"v=DKIM1; k=rsa; p=%s" "%s"\n' "${PUB:0:200}" "${PUB:200}" >"$W/dig.txt"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
[[ "$OUT" == *"sending:    ok"* ]] && grep -q 'TXT oa1._domainkey.example.com' "$W/dig.log" \
  && ok "P9b server status shows sending ok when port 25 is open and the DKIM record carries this box's key" || bad "P9b status open" "$RC $OUT"
printf '"v=DKIM1; k=rsa; p=MIIBsomeoneelse"\n' >"$W/dig.txt"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
[[ "$OUT" == *"sending:    no: add the DNS records below first"* && "$OUT" != *"sending:    ok"* && "$OUT" == *"oa1._domainkey.example.com"*"$PUB"* ]] \
  && ok "P9c a DKIM record with another key (or none): status says sending no, and lists the record" || bad "P9c dkim missing" "$RC $OUT"
: >"$W/dig.txt"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
[[ "$OUT" == *"sending:    no: add the DNS records"* ]] && ok "P9d no DKIM record at all: sending no" || bad "P9d no record" "$RC $OUT"
cp "$W/etc/server.json" "$W/server.json.keep"
jq '.domain = "wavy-bloom.5dive.com"' "$W/server.json.keep" >"$W/etc/server.json"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
[[ "$OUT" == *"sending:    no: 5dive's domain, connect a mailbox"* && "$OUT" != *"sending:    ok"* ]] && ok "P9e a box on <box>.5dive.com: status says it can never send outside" || bad "P9e ours status" "$RC $OUT"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server setup
[[ $RC == 3 && "$OUT" == *"wavy-bloom.5dive.com is 5dive's own domain, so mail from it is refused. Connect your own mailbox (Gmail or Outlook) or your firm's domain."* && "$OUT" != *"Installing"* ]] \
  && ok "P9f re-running setup on such a box (domain from its config) is refused in the same words" || bad "P9f ours rerun" "$RC $OUT"
jq '.domain = "great-flint.5dive.app" | del(.dkim) | .signer = {api:"https://api.example.com", token_file:"/x"}' "$W/server.json.keep" >"$W/etc/server.json"
EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
[[ "$OUT" == *"sending:    signed by 5dive"* && "$OUT" != *"5dive's domain, connect"* ]] && ok "P9g a box on its own 5dive.app name, signed by 5dive: status says it sends (DIVE-9864)" || bad "P9g signer status" "$RC $OUT"
cp "$W/server.json.keep" "$W/etc/server.json"

echo "setup --5dive-app --if-needed: the nightly run and a new agent (DIVE-9924)"
# DIVE-9970: "already on" also means the mail server takes mail: a stand-in greets on its port.
greeter oamail "220 great-flint.5dive.app ESMTP OpenAgent Mail"
mkdir -p "$W/systemd/5dive-mail.service.d"
printf '[Service]\nEnvironment=OAMAIL_MX_PORT=%s\nEnvironment=OAMAIL_MX_HOST=127.0.0.1\n' "$GPORT" >"$W/systemd/5dive-mail.service.d/t.conf"
cp "$W/etc/server.json" "$W/server.json.keep2"; cp "$CFG" "$W/cfg.keep2"
jq '.domain = "great-flint.5dive.app" | .hostname = "great-flint.5dive.app" | del(.dkim) | .signer = {api:"https://api.5dive.com", token_file:"/x"}' "$W/server.json.keep2" >"$W/etc/server.json"
printf '#!/usr/bin/env bash\necho "$*" >>"%s"\nexit 0\n' "$W/ctl2.log" >"$W/systemctl2"; chmod +x "$W/systemctl2"
: >"$W/ctl2.log"; rm -f "$CFG"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' STUB_AGENTS=max EMAIL_SYSTEMCTL="$W/systemctl2" cloud run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"Mail for great-flint.5dive.app is on. 1 agent(s) got an address now, 0 had one already."* && "$OUT" != *"Installing"* \
   && "$(jq -r .address "$CFG")" == "max@great-flint.5dive.app" ]] && ! grep -q '^restart' "$W/ctl2.log" \
  && ok "N7 mail already on for this name: only the agent with no address gets one; nothing reinstalled or restarted" || bad "N7 if-needed" "$RC $OUT $(cat "$W/ctl2.log")"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' STUB_AGENTS=max EMAIL_SYSTEMCTL="$W/systemctl2" cloud run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"0 agent(s) got an address now, 1 had one already."* ]] && ok "N8 run again: nothing to do, said so" || bad "N8 again" "$RC $OUT"
jq '.address = "max@example.com"' "$CFG" >"$W/c" && cat "$W/c" >"$CFG"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' STUB_AGENTS=max EMAIL_SYSTEMCTL="$W/systemctl2" cloud run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"0 agent(s) got an address now, 1 had one already."* && "$(jq -r .address "$CFG")" == "max@example.com" ]] \
  && ok "N8b an agent on the firm's mailbox keeps it" || bad "N8b firm mailbox" "$RC $OUT"
cp "$W/server.json.keep2" "$W/etc/server.json"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' STUB_AGENTS=max EMAIL_SYSTEMCTL="$W/systemctl2" cloud run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"mail is on example.com"*"left as it is"* && "$(jq -r .domain "$W/etc/server.json")" == example.com && "$OUT" != *"Installing"* ]] \
  && ok "N8c the owner's own-domain mail server is never replaced" || bad "N8c own domain" "$RC $OUT"
jq '.domain = "great-flint.5dive.app" | .hostname = "great-flint.5dive.app" | del(.dkim) | .signer = {api:"https://api.5dive.com", token_file:"/x"}' "$W/server.json.keep2" >"$W/etc/server.json"
printf '#!/usr/bin/env bash\n[[ "$1" == is-active ]] && exit 3\nexit 0\n' >"$W/systemctl3"; chmod +x "$W/systemctl3"
CURL_ANSWER='{"domain":"great-flint.5dive.app"}' STUB_AGENTS=max EMAIL_SYSTEMCTL="$W/systemctl3" cloud run server setup --5dive-app --if-needed
[[ "$OUT" == *"Installing OpenAgent Mail"* ]] && ok "N9 the mail server is not running: --if-needed does the whole setup" || bad "N9 not running" "$RC $OUT"
cp "$W/server.json.keep2" "$W/etc/server.json"; cp "$W/cfg.keep2" "$CFG"
rm -rf "$W/systemd/5dive-mail.service.d"

echo "the installed mail server follows the plugin (DIVE-9825)"
mkdir -p "$W/opt"; echo '// old' >"$W/opt/mailserver.ts"; cp "$ROOT/email/mail.ts" "$W/opt/mail.ts"
printf '#!/usr/bin/env bash\necho "$*" >>"%s"\n' "$W/ctl.log" >"$W/systemctl"; chmod +x "$W/systemctl"
EMAIL_MAIL_OPT="$W/opt" EMAIL_SYSTEMCTL="$W/systemctl" EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
cmp -s "$ROOT/email/mailserver.ts" "$W/opt/mailserver.ts" && grep -qx 'restart 5dive-mail' "$W/ctl.log" \
  && ok "U1 an older mail server copy is replaced by the plugin's and restarted" || bad "U1 refresh" "$(cat "$W/ctl.log" 2>/dev/null)"
: >"$W/ctl.log"
EMAIL_MAIL_OPT="$W/opt" EMAIL_SYSTEMCTL="$W/systemctl" EMAIL_SEND_PROBE_HOSTS=$OPEN run server status
! grep -q '^restart' "$W/ctl.log" && ok "U2 already the same: no restart" || bad "U2 needless restart" "$(cat "$W/ctl.log")"

echo "status, disconnect"
OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
[[ "$(jq -c '.data | [.connected,.address,.mode,.gate,.inbound_gate,.held_inbound]' <<<"$OUT")" == "[true,\"$A\",\"local\",\"on\",\"on\",0]" ]] && ok "T1 status --json" || bad "T1 status" "$OUT"
[[ "$(jq -c '.data.allowed' <<<"$OUT")" == "$(jq -c '.allowed // []' "$CFG")" && "$(jq -r '.data.allowed | type' <<<"$OUT")" == array ]] \
  && ok "T1b status --json carries the owner's list (the app's settings screen shows it, DIVE-8404)" || bad "T1b allowed" "$OUT $(cat "$CFG")"
run disconnect max
[[ $RC == 0 && ! -e "$CFG" && ! -e "$W/conn/email-max.env" && "$(jq -c '.agents' "$W/etc/server.json")" == '{}' && "$(cat "$W/channels")" == telegram ]] \
  && ok "T2 disconnect: config, password and server entry gone; channel off" || bad "T2 disconnect" "$RC $OUT"
# DIVE-8404: an agent whose ONLY channel is email (grep -v finds nothing to keep).
echo email >"$W/channels"; mkdir -p "$(dirname "$CFG")"; echo '{"address":"x@example.com","mode":"imap","smtp":{}}' >"$CFG"
run disconnect max
[[ $RC == 0 && ! -e "$CFG" && "$(cat "$W/channels")" == none ]] \
  && ok "T3 disconnect works when email is the agent's only channel (channels=none)" || bad "T3 email-only disconnect" "$RC $OUT"

echo "server status as an agent, not root (DIVE-10046)"
# setup keeps the settings root-only (dir 700, server.json 600): an agent's
# status must say the server is there, never "no mail server" (report 2364).
N=$(mktemp -d); chmod 755 "$N"; install -m 755 "$BIN" "$N/email"
mkdir -p "$N/etc"; echo '{"domain":"example.com","agents":{}}' >"$N/etc/server.json"; chmod 600 "$N/etc/server.json"; chmod 700 "$N/etc"
printf '#!/usr/bin/env bash\nexit 3\n' >"$N/down"; printf '#!/usr/bin/env bash\nexit 0\n' >"$N/up"; chmod 755 "$N/down" "$N/up"
as_agent() { OUT=$(cd / && env -i PATH="$PATH" HOME=/ EMAIL_MAIL_ETC="$1" EMAIL_SYSTEMCTL="$2" setpriv --reuid=65534 --regid=65534 --clear-groups bash "$N/email" server status 2>&1); RC=$?; }
as_agent "$N/etc" "$N/down"
[[ $RC == 0 && "$OUT" == *"this box has a mail server"*"sudo 5dive email server status"* && "$OUT" != *"no mail server"* ]] \
  && ok "N1 not root, settings root-only: says the box has a mail server and to ask with sudo" || bad "N1 root-only settings" "$RC $OUT"
as_agent "$N/none" "$N/up"
[[ $RC == 0 && "$OUT" == *"this box has a mail server"* && "$OUT" != *"no mail server"* ]] \
  && ok "N2 not root, the mail server unit is up: never \"no mail server\"" || bad "N2 unit up" "$RC $OUT"
as_agent "$N/none" "$N/down"
[[ $RC == 0 && "$OUT" == *"no mail server on this box"*"server setup --domain="* ]] \
  && ok "N3 a box with no mail server still says so, with the setup line" || bad "N3 none" "$RC $OUT"
rm -rf "$N"

echo "connect, a Microsoft 365 mailbox (DIVE-8407), against a stand-in Microsoft sign-in"
BUN="${EMAIL_BUN:-$(command -v bun || true)}"
if [[ -z "$BUN" ]]; then
  bad "MS bun" "bun is not on PATH (run: sudo env PATH=\"\$PATH\" bash tests/cli.sh)"
else
  export EMAIL_BUN="$BUN"
  coproc MSSTUB { exec "$BUN" "$ROOT/tests/msstub.ts" 0; }
  GPIDS+=("$MSSTUB_PID")
  read -r -t 20 MSURL MSIMAP MSSMTP <&"${MSSTUB[0]}"
  export EMAIL_MS_AUTHORITY="$MSURL"
  # DIVE-9120: 5dive's own app is built in for every arm below, so the firm's-app arms
  # (--client-id) prove that path is untouched by it. The mail check needs real
  # Microsoft, so it is off except in the arms that point it at the stand-ins.
  FAPP=5d1e0000-9120-4000-8000-0000000000aa
  export EMAIL_MS_DEFAULT_APP="$FAPP" EMAIL_MS_CHECK=0
  ctl() { curl -fsS -X POST "$MSURL/_ctl" -d "$1" >/dev/null; }
  APP=1b2c3d4e-0000-4000-8000-123456789abc
  PEND="$W/conn/email-max.ms-pending.json"
  rm -f "$CFG"; echo telegram >"$W/channels"; printf 'EMAIL_PASSWORD=old-pw\n' >"$W/conn/email-max.env"
  run connect max --address=$A --provider=microsoft --client-id=not-an-id
  [[ $RC == 3 && ! -e "$CFG" && ! -e "$PEND" ]] && ok "MS1 a client id that is not an app id is refused before Microsoft is asked" || bad "MS1 bad client id" "$RC $OUT"
  ctl '{"who":"max@example.com","pending":99}'
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  [[ $RC == 6 && "$OUT" == *"https://microsoft.com/devicelogin"* && "$OUT" == *"K7QZ-4MPL"* && "$OUT" == *"signs in as $A"* && "$OUT" == *"run the same connect again"* \
     && ! -e "$CFG" && "$(stat -c '%a %U' "$PEND")" == "600 root" \
     && "$(curl -fsS "$MSURL/_log" | jq -r '.[-1] | [.path,.tenant,.fields.client_id,(.fields.scope|contains("IMAP.AccessAsUser.All") and contains("SMTP.Send") and contains("offline_access"))] | @tsv')" == "devicecode	example.com	$APP	true" ]] \
    && ok "MS2 --device-code first run: Microsoft's link and code for whoever signs in as the mailbox; the firm's tenant (from the address) and app; the waiting sign-in kept root-only; nothing written" \
    || bad "MS2 start" "$RC $OUT $(curl -fsS "$MSURL/_log")"
  EMAIL_MS_WAIT=1 run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  [[ $RC == 6 && "$OUT" == *"Not signed in yet"* && "$OUT" == *"K7QZ-4MPL"* && -e "$PEND" && ! -e "$CFG" \
     && "$(curl -fsS "$MSURL/_log" | jq '[.[] | select(.path == "devicecode")] | length')" == 1 ]] \
    && ok "MS3 run again before the sign-in: still waiting, the SAME code (no new one), nothing written" || bad "MS3 pending" "$RC $OUT"
  ctl '{"who":"ann@example.com","pending":0}'
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  [[ $RC == 3 && "$OUT" == *"signed in ann@example.com, not $A"* && ! -e "$CFG" && ! -e "$PEND" ]] \
    && ok "MS4 someone else signed in: refused (the agent must read ITS mailbox), nothing written" || bad "MS4 wrong account" "$RC $OUT"
  ctl '{"who":"max@example.com","pending":0}'
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code --name=Max
  RT=$(jq -r '.oauth.refresh_token // empty' "$CFG" 2>/dev/null)
  [[ $RC == 0 && "$(stat -c '%a %U' "$CFG")" == "600 $ME" && "$RT" == rt-* && "$OUT" != *"$RT"* \
     && "$(jq -c '[.address,.mode,.oauth.provider,.oauth.tenant,.oauth.client_id,.imap.host,.imap.port,.imap.secure,.smtp.host,.smtp.port,.smtp.secure,.imap.user]' "$CFG")" == "[\"$A\",\"imap\",\"microsoft\",\"example.com\",\"$APP\",\"outlook.office365.com\",993,true,\"smtp.office365.com\",587,false,\"$A\"]" \
     && "$(jq -c '[.imap.pass, .smtp.pass]' "$CFG")" == "[null,null]" && ! -e "$W/conn/email-max.env" && ! -e "$PEND" \
     && "$(cat "$W/channels")" == "telegram,email" ]] \
    && ok "MS5 signed in as the mailbox: 0600 config with the Microsoft sign-in and Microsoft's servers, no password anywhere (an old one deleted), token never printed, channel on" \
    || bad "MS5 connect" "$RC $OUT $(cat "$CFG" 2>/dev/null)"
  OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
  [[ "$(jq -c '.data | [.connected,.signin,.spam_filter]' <<<"$OUT")" == '[true,"microsoft","provider"]' ]] && ok "MS6 status says the mailbox signs in through Microsoft" || bad "MS6 status" "$OUT"
  ctl '{"pending":99}'
  run connect max --provider=microsoft --device-code
  [[ $RC == 6 && "$OUT" == *"K7QZ-4MPL"* && "$(jq -r '.oauth.refresh_token' "$CFG")" == "$RT" \
     && "$(curl -fsS "$MSURL/_log" | jq -r '.[-1] | [.tenant,.fields.client_id] | @tsv')" == "example.com	$APP" ]] \
    && ok "MS7 sign in again later with just --provider=microsoft: address and the firm's app come from the config, which stays working until the new sign-in lands" \
    || bad "MS7 re-sign-in" "$RC $OUT"
  run disconnect max
  [[ $RC == 0 && ! -e "$CFG" && ! -e "$PEND" && "$OUT" == *"Microsoft sign-in is deleted"* ]] && ok "MS8 disconnect deletes the sign-in and any waiting one" || bad "MS8 disconnect" "$RC $OUT"
  ctl '{"pending":0,"error":"authorization_declined"}'
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code
  [[ $RC == 6 && "$OUT" == *"declined at Microsoft"* && ! -e "$CFG" && ! -e "$PEND" ]] && ok "MS9 the sign-in declined at Microsoft: said in words, nothing written, next run starts fresh" || bad "MS9 declined" "$RC $OUT"
  ctl '{"error":null,"start_error":"invalid_request"}'
  run connect max --address=$A --provider=microsoft --client-id=$APP --device-code --tenant=72f988bf-86f1-41af-91ab-2d7cd011db47
  [[ $RC == 6 && "$OUT" == *"Allow public client flows"* && ! -e "$PEND" ]] && ok "MS10 the firm's app is not set for this sign-in: names the one switch their IT turns on" || bad "MS10 public client" "$RC $OUT"

  echo "  the sign-in link (the default: security defaults refuse the device code)"
  ctl '{"error":null,"start_error":null,"who":"max@example.com"}'
  rm -f "$CFG" "$PEND"; echo telegram >"$W/channels"
  N0=$(curl -fsS "$MSURL/_log" | jq length)
  run connect max --address=$A --provider=microsoft --client-id=$APP
  LINK=$(jq -r '.link // empty' "$PEND" 2>/dev/null); Q="${LINK#*\?}"
  qp() { python3 -c 'import sys,urllib.parse;print(urllib.parse.parse_qs(sys.argv[1]).get(sys.argv[2],[""])[0])' "$Q" "$1"; }
  [[ $RC == 6 && "$OUT" == *"opens this link"* && "$OUT" == *"$LINK"* && "$OUT" == *"copies the whole address"* && "$OUT" == *"--code="* \
     && "$LINK" == "$MSURL/example.com/oauth2/v2.0/authorize?"* && "$(qp client_id)" == "$APP" \
     && "$(qp redirect_uri)" == https://login.microsoftonline.com/common/oauth2/nativeclient && "$(qp code_challenge_method)" == S256 \
     && "$(qp login_hint)" == "$A" && "$(qp scope)" == *IMAP.AccessAsUser.All*SMTP.Send*offline_access* && -n "$(qp state)" \
     && "$(jq -r .kind "$PEND")" == link && "$(stat -c '%a %U' "$PEND")" == "600 root" && "$OUT" != *"$(jq -r .verifier "$PEND")"* \
     && ! -e "$CFG" && "$(curl -fsS "$MSURL/_log" | jq length)" == "$N0" ]] \
    && ok "MS11 default first run: a sign-in link (the firm's tenant and app, PKCE, the mailbox as hint), what to send back, the waiting sign-in root-only with its verifier never printed; Microsoft not asked yet, nothing written" \
    || bad "MS11 link start" "$RC $OUT"
  ST=$(qp state); CH=$(qp code_challenge)
  run connect max --address=$A --provider=microsoft --client-id=$APP
  [[ $RC == 6 && "$(jq -r .link "$PEND")" == "$LINK" && "$OUT" == *"$LINK"* ]] && ok "MS12 run again before the sign-in: the SAME link" || bad "MS12 same link" "$RC $OUT"
  run connect max --provider=microsoft --code="hello there"
  [[ $RC == 3 && "$OUT" == *"not the address of the page"* && "$OUT" == *"same link still works"* && -e "$PEND" && ! -e "$CFG" ]] \
    && ok "MS13 something that is not the page address: said so, the same link still works" || bad "MS13 bad paste" "$RC $OUT"
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-x&state=someone-else"
  [[ $RC == 6 && "$OUT" == *"different sign-in link"* && ! -e "$PEND" && ! -e "$CFG" ]] \
    && ok "MS14 the address of another sign-in link (state differs): refused, the waiting one dropped" || bad "MS14 state" "$RC $OUT"
  run connect max --address=$A --provider=microsoft --client-id=$APP
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?error=access_denied&error_description=AADSTS65004&state=$ST"
  [[ $RC == 6 && "$OUT" == *"declined at Microsoft"* && ! -e "$PEND" && ! -e "$CFG" ]] && ok "MS15 the sign-in declined at Microsoft (error in the page address): said in words, nothing written" || bad "MS15 declined" "$RC $OUT"
  run connect max --address=$A --provider=microsoft --client-id=$APP
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-1\",\"challenge\":\"$CH\",\"who\":\"ann@example.com\"}"
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-1&state=$ST&session_state=s1"
  [[ $RC == 3 && "$OUT" == *"signed in ann@example.com, not $A"* && ! -e "$CFG" && ! -e "$PEND" ]] && ok "MS16 someone else signed in through the link: refused, nothing written" || bad "MS16 wrong account" "$RC $OUT"
  run connect max --address=$A --provider=microsoft --client-id=$APP
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-2\",\"challenge\":\"$CH\",\"who\":\"max@example.com\"}"
  run connect max --provider=microsoft --name=Max --code="'https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-2&state=$ST&session_state=s2'"
  RT=$(jq -r '.oauth.refresh_token // empty' "$CFG" 2>/dev/null)
  [[ $RC == 0 && "$RT" == rt-* && "$OUT" != *"$RT"* && "$(stat -c '%a %U' "$CFG")" == "600 $ME" && ! -e "$PEND" && ! -e "$PEND.done" \
     && "$(jq -c '[.oauth.provider,.oauth.tenant,.oauth.client_id,.imap.host,.imap.user]' "$CFG")" == "[\"microsoft\",\"example.com\",\"$APP\",\"outlook.office365.com\",\"$A\"]" \
     && "$(curl -fsS "$MSURL/_log" | jq -r '.[-1].fields | [.grant_type,.code,.redirect_uri,(.code_verifier|length>40)] | @tsv')" == "authorization_code	ac-2	https://login.microsoftonline.com/common/oauth2/nativeclient	true" \
     && "$(cat "$W/channels")" == "telegram,email" ]] \
    && ok "MS17 the page address sent back (quoted, as people paste it): the code and THIS server's verifier go to Microsoft once, 0600 config with the sign-in, token never printed, channel on" \
    || bad "MS17 link connect" "$RC $OUT $(curl -fsS "$MSURL/_log" | jq -c '.[-1]')"
  run connect max --address=$A --provider=microsoft --client-id=$APP
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state)
  ctl '{"code_error":"invalid_grant"}'
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-3&state=$ST"
  [[ $RC == 6 && "$OUT" == *"new link"* && ! -e "$PEND" && "$(jq -r .oauth.refresh_token "$CFG")" == "$RT" ]] \
    && ok "MS18 a code Microsoft no longer takes (used, or over 10 minutes): asks for a new link, the working sign-in untouched" || bad "MS18 expired code" "$RC $OUT"
  ctl '{"code_error":null}'
  # Switching mailbox: the config holds max@, the link is for desk@; --code alone must finish desk@ (found live).
  run connect max --address=desk@example.com --provider=microsoft --client-id=$APP
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-5\",\"challenge\":\"$CH\",\"who\":\"desk@example.com\"}"
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-5&state=$ST"
  [[ $RC == 0 && "$(jq -r '[.address,.imap.user] | join(" ")' "$CFG")" == "desk@example.com desk@example.com" && ! -e "$PEND" ]] \
    && ok "MS20 switching mailbox: --code alone finishes the mailbox the link was made for, not the one connected now" || bad "MS20 switch" "$RC $OUT $(jq -c . "$CFG")"
  rm -f "$PEND"
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?code=ac-4"
  [[ $RC == 2 && "$OUT" == *"no Microsoft sign-in is waiting"* ]] && ok "MS19 --code with no link waiting: says to make one first" || bad "MS19 no pending" "$RC $OUT"

  echo "  5dive's own Microsoft app (DIVE-9120): no IT setup, work or personal mailboxes"
  ctl '{"code_error":null,"tid":null,"imap_off":false,"smtp_off":false,"who":"max@example.com"}'
  rm -f "$CFG" "$PEND"; echo telegram >"$W/channels"
  OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1); M1=$(jq -c '.data.microsoft_app' <<<"$OUT")
  OUT=$(EMAIL_MS_DEFAULT_APP="" FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1); M0=$(jq -c '.data.microsoft_app' <<<"$OUT")
  [[ "$M1 $M0" == "true false" ]] && ok "MS21 status --json says whether 5dive's Microsoft app is built in (the app's Outlook chip shows only then)" || bad "MS21 microsoft_app" "$M1 $M0"
  N0=$(curl -fsS "$MSURL/_log" | jq length)
  OUT=$(bash "$BIN" connect max --address=$A --provider=microsoft --json 2>/dev/null); RC=$?
  LINK=$(jq -r '.data.link // empty' <<<"$OUT" 2>/dev/null); Q="${LINK#*\?}"
  [[ $RC == 6 && "$(jq -r '[.ok,.data.waiting,.data.address,(.data.expires_at > 0)] | @tsv' <<<"$OUT")" == "true	microsoft_signin	$A	true" \
     && "$LINK" == "$MSURL/common/oauth2/v2.0/authorize?"* && "$(qp client_id)" == "$FAPP" && "$(qp code_challenge_method)" == S256 \
     && "$(jq -r .link "$PEND")" == "$LINK" && "$(stat -c '%a %U' "$PEND")" == "600 root" && "$OUT" != *"$(jq -r .verifier "$PEND")"* \
     && ! -e "$CFG" && "$(curl -fsS "$MSURL/_log" | jq length)" == "$N0" ]] \
    && ok "MS22 no --client-id: 5dive's app at Microsoft's common sign-in (any firm, or Outlook.com); --json gives the link alone for the app; the verifier stays root-only; nothing written" \
    || bad "MS22 default app link" "$RC $OUT"
  ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-21\",\"challenge\":\"$CH\",\"imap_off\":true}"
  STUBS=(--imap-host=127.0.0.1 "--imap-port=$MSIMAP" --smtp-host=127.0.0.1 "--smtp-port=$MSSMTP")
  EMAIL_MS_CHECK=1 EMAIL_MS_CHECK_PLAIN=1 run connect max --provider=microsoft "${STUBS[@]}" --code="code=ac-21&state=$ST"
  [[ $RC == 6 && "$OUT" == *"IMAP is turned off for this mailbox"* && "$OUT" == *"Manage email apps"* && "$OUT" == *"Nothing is connected"* && ! -e "$CFG" && ! -e "$PEND" && ! -e "$PEND.done" ]] \
    && ok "MS23 IMAP turned off for the mailbox: Microsoft took the sign-in, the check says which switch the admin ticks, nothing written" || bad "MS23 imap off" "$RC $OUT"
  run connect max --address=$A --provider=microsoft
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-22\",\"challenge\":\"$CH\",\"imap_off\":false,\"smtp_off\":true}"
  EMAIL_MS_CHECK=1 EMAIL_MS_CHECK_PLAIN=1 run connect max --provider=microsoft "${STUBS[@]}" --code="code=ac-22&state=$ST"
  [[ $RC == 6 && "$OUT" == *"sending is turned off"* && "$OUT" == *"Authenticated SMTP"* && ! -e "$CFG" && ! -e "$PEND" ]] \
    && ok "MS24 Authenticated SMTP turned off (5.7.139): said in words with where to tick it, nothing written" || bad "MS24 smtp off" "$RC $OUT"
  run connect max --address=$A --provider=microsoft
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-23\",\"challenge\":\"$CH\",\"smtp_off\":false}"
  EMAIL_MS_CHECK=1 EMAIL_MS_CHECK_PLAIN=1 run connect max --provider=microsoft --name=Max "${STUBS[@]}" --code="code=ac-23&state=$ST"
  RT=$(jq -r '.oauth.refresh_token // empty' "$CFG" 2>/dev/null)
  [[ $RC == 0 && "$RT" == rt-* && "$OUT" != *"$RT"* && "$OUT" == *"5dive's Microsoft app"* && "$OUT" == *"Microsoft 365"* \
     && "$(jq -c '[.oauth.provider,.oauth.tenant,.oauth.client_id,.imap.user,(.oauth|has("access_token"))]' "$CFG")" == "[\"microsoft\",\"common\",\"$FAPP\",\"$A\",false]" \
     && ! -e "$PEND" && ! -e "$PEND.done" && "$(cat "$W/channels")" == "telegram,email" ]] \
    && ok "MS25 the app's paste (code=…&state=…), IMAP and SMTP both log in: connected through 5dive's app at common, only the refresh token kept, never printed" \
    || bad "MS25 default app connect" "$RC $OUT $(jq -c . "$CFG" 2>/dev/null)"
  echo "  OneDrive and SharePoint through the same sign-in (DIVE-9474)"
  export EMAIL_GRAPH_BASE="$MSURL/v1.0"
  OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
  [[ "$(jq -c '.data | [.files,.files_ready,.files_why]' <<<"$OUT")" == '["off",true,""]' ]] && ok "F1 status --json: files off, ready (a Microsoft mailbox, online)" || bad "F1 status files" "$OUT"
  RT0=$(jq -r .oauth.refresh_token "$CFG"); N0=$(curl -fsS "$MSURL/_log" | jq length)
  OUT=$(bash "$BIN" files max on --json 2>/dev/null); RC=$?
  LINK=$(jq -r '.data.link // empty' <<<"$OUT" 2>/dev/null); Q="${LINK#*\?}"
  [[ $RC == 6 && "$(jq -r '[.ok,.data.waiting,.data.address,.data.files] | @tsv' <<<"$OUT")" == "true	microsoft_signin	$A	all" \
     && "$(qp scope)" == *"IMAP.AccessAsUser.All"* && "$(qp scope)" == *"https://graph.microsoft.com/Files.ReadWrite"* && "$(qp scope)" == *"https://graph.microsoft.com/Sites.ReadWrite.All"* \
     && "$(qp client_id)" == "$FAPP" && "$(jq -r .files "$PEND")" == all && "$(jq -r .oauth.refresh_token "$CFG")" == "$RT0" && "$(curl -fsS "$MSURL/_log" | jq length)" == "$N0" ]] \
    && ok "F2 files on: one sign-in link from the SAME app asking mail + OneDrive + SharePoint; the mailbox is untouched until it finishes" || bad "F2 files on" "$RC $OUT"
  ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-f1\",\"challenge\":\"$CH\",\"who\":\"max@example.com\"}"
  OUT=$(bash "$BIN" connect max --provider=microsoft --code="code=ac-f1&state=$ST" --json 2>/dev/null); RC=$?
  RT=$(jq -r .oauth.refresh_token "$CFG")
  [[ $RC == 0 && "$(jq -r '[.data.connected,.data.files] | @tsv' <<<"$OUT")" == "true	onedrive_sharepoint" && "$(jq -r .files "$CFG")" == onedrive_sharepoint \
     && "$RT" != "$RT0" && "$OUT" != *"$RT"* && "$(jq -r .oauth.client_id "$CFG")" == "$FAPP" && ! -e "$PEND" \
     && "$(curl -fsS "$MSURL/_log" | jq -r '[.[] | select(.path | startswith("graph"))] | length')" == 2 ]] \
    && ok "F3 the app's usual paste finishes it: OneDrive and SharePoint each answered with a token from the same refresh token, the newest one kept, files on" || bad "F3 files finish" "$RC $OUT $(jq -c . "$CFG")"
  OUT=$(FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
  [[ "$(jq -r .data.files <<<"$OUT")" == onedrive_sharepoint ]] && ok "F4 status says files: onedrive_sharepoint" || bad "F4 status on" "$OUT"
  run files max on
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-f2\",\"challenge\":\"$CH\",\"sites_refused\":true}"
  run connect max --provider=microsoft --code="code=ac-f2&state=$ST"
  [[ $RC == 0 && "$(jq -r .files "$CFG")" == onedrive && "$OUT" == *"admin may have to allow it once"* && "$OUT" == *"OneDrive works"* ]] \
    && ok "F5 SharePoint refused (the company's admin has not allowed it): OneDrive alone is on, said in plain words" || bad "F5 sharepoint refused" "$RC $OUT"
  run files max on
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state)
  run connect max --provider=microsoft --code="error=access_denied&error_subcode=cancel&state=$ST"
  [[ $RC == 6 && "$OUT" == *"company's admin has to allow this once"* && "$OUT" == *"adminconsent"* && "$OUT" == *"Sites.ReadWrite.All"* && "$OUT" == *"OneDrive only"* && "$(jq -r .files "$CFG")" == onedrive ]] \
    && ok "F6 Microsoft's 'Need admin approval': the admin link asks for files too, OneDrive-only offered, the switch as it was" || bad "F6 admin approval" "$RC $OUT"
  run files max on --onedrive-only
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"
  [[ $RC == 6 && "$(qp scope)" == *"Files.ReadWrite"* && "$(qp scope)" != *"Sites."* ]] && ok "F7 --onedrive-only asks for OneDrive alone" || bad "F7 onedrive only" "$RC $(qp scope)"
  ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-f3\",\"challenge\":\"$CH\",\"sites_refused\":false,\"files_refused\":true}"
  run connect max --provider=microsoft --code="code=ac-f3&state=$ST"
  [[ $RC == 6 && "$OUT" == *"did not allow its files"* && "$OUT" == *"Mail is unchanged"* && "$(jq -r .files "$CFG")" == onedrive ]] \
    && ok "F8 Microsoft signed in but gave no files token: refused in words, mail and the switch unchanged" || bad "F8 files refused" "$RC $OUT"
  ctl '{"files_refused":false}'
  OUT=$(bash "$BIN" files max off --json 2>/dev/null); RC=$?
  [[ $RC == 0 && "$(jq -r .data.files <<<"$OUT")" == off && "$(jq -r .files "$CFG")" == off && "$(jq -r .oauth.provider "$CFG")" == microsoft ]] \
    && ok "F9 files off: the agent's file tools stop, the mailbox stays connected" || bad "F9 files off" "$RC $OUT"
  touch "$W/local-only"
  SJ=$(FIVE_LOCAL_ONLY_FILE="$W/local-only" FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>&1)
  FIVE_LOCAL_ONLY_FILE="$W/local-only" run files max on
  [[ "$(jq -c '.data | [.files_ready,.files_why]' <<<"$SJ")" == '[false,"offline"]' && $RC == 10 && "$OUT" == *"need the internet"* ]] \
    && ok "F10 an offline box: status says files are not ready (offline), files on refuses in words" || bad "F10 offline" "$RC $OUT"
  rm -f "$W/local-only"
  run connect max --address=pat@outlook.com --provider=microsoft
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-24\",\"challenge\":\"$CH\",\"who\":\"pat@outlook.com\",\"tid\":\"9188040d-6c67-4c5b-b112-36a304b66dad\"}"
  run connect max --provider=microsoft --code="code=ac-24&state=$ST"
  [[ $RC == 0 && "$(jq -r '[.address,.smtp.host,.imap.host,.oauth.tenant] | join(" ")' "$CFG")" == "pat@outlook.com smtp-mail.outlook.com outlook.office365.com common" \
     && "$OUT" == *"Outlook.com"* && "$OUT" == *"account.microsoft.com"* ]] \
    && ok "MS26 a personal Outlook.com account: sends through smtp-mail.outlook.com, and is told where to end the access itself" || bad "MS26 consumer" "$RC $OUT $(jq -c . "$CFG")"
  ctl '{"tid":null,"who":"max@example.com"}'
  run connect max --address=$A --provider=microsoft
  ST=$(Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; qp state)
  run connect max --provider=microsoft --code="error=access_denied&error_description=AADSTS90094%3a+Admin+approval+required.&state=$ST"
  [[ $RC == 6 && "$OUT" == *"its Microsoft admin has approved"* && "$OUT" == *"/organizations/v2.0/adminconsent?client_id=$FAPP"* && ! -e "$PEND" ]] \
    && ok "MS27 the firm only lets in admin-approved apps (AADSTS90094): plain words plus the one link the admin opens" || bad "MS27 admin consent" "$RC $OUT"
  run connect max --address=$A --provider=microsoft --json
  ST=$(Q=$(jq -r .data.link "$PEND"); Q="${Q#*\?}"; qp state)
  OUT=$(bash "$BIN" connect max --provider=microsoft --json --code="code=x&state=other" 2>/dev/null); RC=$?
  OUT2=$(bash "$BIN" connect max --provider=microsoft --json --code="hello" 2>/dev/null); RC2=$?
  [[ $RC == 6 && "$(jq -r '[.ok,.error.code,(.error.message|test("different sign-in link"))] | @tsv' <<<"$OUT")" == "false	6	true" && "$RC2" == 2 && "$(jq -r .ok <<<"$OUT2")" == false ]] \
    && ok "MS27b with --json a refusal is also an {ok:false} envelope on stdout (the app keeps the exit code only then)" || bad "MS27b json refusal" "$RC $OUT | $RC2 $OUT2"
  run connect max --address=$A --provider=microsoft --client-id=$APP
  ST=$(Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; qp state)
  run connect max --provider=microsoft --code="error=access_denied&error_description=AADSTS65001%3a+consent+missing&state=$ST"
  [[ $RC == 6 && "$OUT" == *"missing your IT's consent"* && "$OUT" != *adminconsent* ]] \
    && ok "MS28 the same refusal on the firm's own app: points at the firm's IT, no 5dive link" || bad "MS28 firm consent" "$RC $OUT"
  echo "  DIVE-9314: what the live sign-ins met"
  rm -f "$CFG" "$PEND"
  run connect max --address=$A --provider=microsoft
  ST=$(Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; qp state)
  run connect max --provider=microsoft --code="https://login.microsoftonline.com/common/oauth2/nativeclient?error=access_denied&error_subcode=cancel&state=$ST"
  [[ $RC == 6 && "$OUT" == *"Need admin approval"* && "$OUT" == *"/organizations/v2.0/adminconsent?client_id=$FAPP"* && "$OUT" != *"declined at Microsoft"* && ! -e "$PEND" && ! -e "$CFG" ]] \
    && ok "MS30 Microsoft's \"Need admin approval\" page sent back (access_denied, subcode cancel, no code): the admin's one link, not \"declined\"" || bad "MS30 admin page" "$RC $OUT"
  run connect max --address=$A --provider=microsoft
  Q=$(jq -r .link "$PEND"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-31\",\"challenge\":\"$CH\",\"imap_off\":false,\"smtp_off\":false,\"imap_not_ready\":true}"
  EMAIL_MS_CHECK=1 EMAIL_MS_CHECK_PLAIN=1 run connect max --provider=microsoft "${STUBS[@]}" --code="code=ac-31&state=$ST"
  ctl '{"imap_not_ready":false}'
  [[ $RC == 6 && "$OUT" == *"still setting up this mailbox"* && "$OUT" != *"turned off"* && "$OUT" == *"Nothing is connected"* && ! -e "$CFG" && ! -e "$PEND" ]] \
    && ok "MS31 a freshly licensed mailbox (\"authenticated but not connected\"): try again in an hour, not \"IMAP is turned off\"; nothing written" || bad "MS31 not ready" "$RC $OUT"
  OUT=$(bash "$BIN" connect max --address=$A --provider=microsoft --json 2>/dev/null)
  Q=$(jq -r .data.link <<<"$OUT"); Q="${Q#*\?}"; ST=$(qp state); CH=$(qp code_challenge)
  ctl "{\"code\":\"ac-32\",\"challenge\":\"$CH\"}"
  OUT=$(EMAIL_MS_CHECK=1 EMAIL_MS_CHECK_PLAIN=1 bash "$BIN" connect max --provider=microsoft --name=Max "${STUBS[@]}" --json --code="code=ac-32&state=$ST" 2>/dev/null); RC=$?
  [[ $RC == 0 && "$(jq -r '[.ok,.data.connected,.data.address,.data.account,.data.app] | @tsv' <<<"$OUT")" == "true	true	$A	microsoft_365	5dive" \
     && "$(wc -l <<<"$OUT")" == 1 && "$OUT" != *rt-* && "$(jq -r .oauth.refresh_token "$CFG")" == rt-* ]] \
    && ok "MS32 the finish with --json: one {ok:true} envelope on stdout (connected, which account, which app), no prose, no token" || bad "MS32 json finish" "$RC $OUT"
  rm -f "$PEND" "$CFG"
  OUT=$(EMAIL_MS_DEFAULT_APP="" bash "$BIN" connect max --address=$A --provider=microsoft 2>&1); RC=$?
  [[ $RC == 2 && "$OUT" == *"--client-id=<id>"* && ! -e "$PEND" ]] && ok "MS29 a box with no 5dive app (Enterprise, or before it is registered): asks for the firm's --client-id as before" || bad "MS29 no default" "$RC $OUT"
fi

echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
