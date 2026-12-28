#!/usr/bin/env bash
# DIVE-9970 — mail for <agent>@<name>.5dive.app on a server that already runs
# a mail server, and the agent told its own address. Runs as root, like
# tests/cli.sh (connect writes another user's files): sudo bash tests/dive9970.sh
#
# postfix, ss, systemctl and ufw are stand-ins: every arm grades what the CLI
# asked of them and the files it left. The M arms run the real mail server
# (node, after `bun install` in email/) against a port another program holds.
set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/email/bin/email"
W=$(mktemp -d); chmod 755 "$W"; PIDS=()  # the agent user walks into it (its own files are written as it)
trap '(( ${#PIDS[@]} )) && kill "${PIDS[@]}" 2>/dev/null; rm -rf "$W"' EXIT
PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [[ -n "${2:-}" ]] && sed 's/^/       /' <<<"$2"; }
ME="${SUDO_USER:-root}"; unset SUDO_UID SUDO_GID SUDO_USER  # the arms run as the owner, whoever starts them
D=great-flint.5dive.app
PF="$W/postfix"

mkdir -p "$W/home/agent-max/.claude" "$W/home/agent-bo/.codex" "$W/conn" "$W/etc" "$W/spool" "$W/systemd" "$PF" "$W/opt"
chown -R "$ME" "$W/home"

# 5dive: max is a Claude Code agent, bo a Codex one.
cat >"$W/5dive" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "agent info") case "$3" in max) t=claude ;; bo) t=codex ;; *) exit 4 ;; esac
    printf '{"ok":true,"data":{"name":"%s","type":"%s","channels":"telegram,email"}}\n' "$3" "$t" ;;
  # What the agent would load on this restart: is its address in its instructions yet?
  "agent restart") grep -qs "5dive:email-address" "$AGENT_HOME_ROOT/agent-$3/.claude/CLAUDE.md" "$AGENT_HOME_ROOT/agent-$3/.codex/AGENTS.md" \
      && echo "restart $3 saw its address" >>"$STUB_LOG" ;;
  "agent list") printf '{"ok":true,"data":[%s]}\n' "$(for a in ${STUB_AGENTS:-}; do printf '{"name":"%s"}' "$a"; done | sed 's/}{/},{/g')" ;;
esac
exit 0
STUB
# postconf: -c <dir> -h <p> reads main.cf (empty when unset), -e "<p> = <v>" writes it.
cat >"$W/postconf" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$PF_LOG"
[[ "$1" == -c ]] || exit 9
cf="$2/main.cf"; touch "$cf"
case "$3" in
  -h) sed -n "s/^$4[[:space:]]*=[[:space:]]*//p" "$cf" | tail -1 ;;
  -e) p="${4%% =*}"; v="${4#* = }"
      if grep -q "^$p[[:space:]]*=" "$cf"; then
        awk -v p="$p" -v v="$v" '$0 ~ "^"p"[ \t]*=" { print p " = " v; next } { print }' "$cf" >"$cf.t" && cat "$cf.t" >"$cf" && rm -f "$cf.t"
      else echo "$p = $v" >>"$cf"; fi ;;
  *) exit 9 ;;
esac
STUB
printf '#!/usr/bin/env bash\necho "postmap $*" >>"$PF_LOG"\nf="${1#hash:}"; touch "$f.db"\n' >"$W/postmap"
# systemctl: agents run, except the ones named in STUB_OFF (stopped) and STUB_FAILED.
cat >"$W/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$CTL_LOG"
if [[ "$1 $2" == "is-active 5dive-agent@"* ]]; then
  a="${2#5dive-agent@}"; a="${a%.service}"
  [[ " ${STUB_OFF:-} " == *" $a "* ]] && { echo inactive; exit 3; }
  [[ " ${STUB_FAILED:-} " == *" $a "* ]] && { echo failed; exit 3; }
  echo active
fi
exit 0
STUB
printf '#!/usr/bin/env bash\n[[ -n "${SS_LINE:-}" ]] && echo "$SS_LINE"\nexit 0\n' >"$W/ss"
printf '#!/usr/bin/env bash\nexit 1\n' >"$W/ufw"
printf '#!/usr/bin/env bash\necho "$*" >>"%s"\nprintf "%%s" "$CURL_ANSWER"\n' "$W/curl.log" >"$W/curl"
chmod +x "$W"/{5dive,postconf,postmap,systemctl,ss,ufw,curl}
printf 'CONNECTORD_TOKEN=t\n' >"$W/conn.env"

export STUB_LOG="$W/5dive.log" PF_LOG="$W/pf.log" CTL_LOG="$W/ctl.log"
export EMAIL_5DIVE_BIN="$W/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_NO_FILTERS=1
export EMAIL_SYSTEMD_DIR="$W/systemd" EMAIL_SS="$W/ss" EMAIL_UFW="$W/ufw" EMAIL_SYSTEMCTL="$W/systemctl"
export EMAIL_POSTFIX_DIR="$PF" EMAIL_POSTCONF="$W/postconf" EMAIL_POSTMAP="$W/postmap" EMAIL_MAIL_OPT="$W/opt"
export EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/none" EMAIL_API_BASE_FILE="$W/none" EMAIL_CONNECTORD_ENV="$W/conn.env"
export CURL_ANSWER="{\"domain\":\"$D\"}" EMAIL_MX_WAIT=1
run() { : >"$STUB_LOG"; : >"$PF_LOG"; : >"$CTL_LOG"; OUT=$(bash "$BIN" "$@" 2>&1); RC=$?; }
fn()  { OUT=$(bash -c 'source "$1"; shift; "$@"' _ "$BIN" "$@" 2>&1); RC=$?; }
SS_POSTFIX='LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("master",pid=1,fd=13))'
PDROP="$W/systemd/5dive-mail.service.d/behind-postfix.conf"

greeter() {  # <name> <greeting> [<address>]: a fake mail server, its port in $GPORT
  local d="$W/g-$1"; mkdir -p "$d"
  python3 "$ROOT/tests/greeter.py" "$2" "$d/port" "$d/log" "${@:3}" >/dev/null 2>&1 & PIDS+=($!)
  local _i; for _i in $(seq 50); do [[ -s "$d/port" ]] && break; sleep 0.1; done
  GPORT=$(cat "$d/port")
}
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

echo "who holds port 25"
SS_LINE="" fn _mx_holder;        H1="$OUT"
SS_LINE="$SS_POSTFIX" fn _mx_holder; H2="$OUT"
SS_LINE='LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("exim4",pid=1,fd=3))' fn _mx_holder; H3="$OUT"
bash -c 'exec -a "node --experimental-strip-types /opt/5dive/oamail/mailserver.ts" sleep 30' & OURS=$!; PIDS+=("$OURS"); sleep 0.2
SS_LINE="LISTEN 0 511 0.0.0.0:25 0.0.0.0:* users:((\"node\",pid=$OURS,fd=21))" fn _mx_holder; H4="$OUT"
echo 'inet_interfaces = loopback-only' >"$PF/main.cf"
SS_LINE="$SS_POSTFIX" fn _mx_holder; H5="$OUT"
rm -f "$PF/main.cf"
[[ "$H1|$H2|$H3|$H4|$H5" == "none|postfix|other:exim4|ours|postfix-local" ]] \
  && ok "W1 nobody, postfix, another mail server, this one, a local-only postfix: each told apart" || bad "W1 holder" "$H1|$H2|$H3|$H4|$H5"

echo "behind postfix: appended to, never replaced"
cat >"$PF/main.cf" <<EOF
myhostname = mail.example.org
relay_domains = example.net
smtpd_recipient_restrictions = permit_mynetworks, reject_unauth_destination
EOF
fn _behind_postfix "$D"
[[ $RC == 0 && "$(sed -n 's/^relay_domains = //p' "$PF/main.cf")" == "example.net, $D" \
   && "$(sed -n 's/^transport_maps = //p' "$PF/main.cf")" == "hash:$PF/transport_5dive" \
   && "$(sed -n 's/^smtpd_recipient_restrictions = //p' "$PF/main.cf")" == "permit_mynetworks, reject_unauth_destination, check_recipient_access hash:$PF/verify_5dive" \
   && "$(sed -n 's/^myhostname = //p' "$PF/main.cf")" == mail.example.org ]] \
  && ok "B1 postfix: relay_domains, transport_maps and the recipient check are added after what was there; nothing else touched" || bad "B1 main.cf" "$RC $OUT $(cat "$PF/main.cf")"
[[ "$(cat "$PF/transport_5dive")" == "$D smtp:[127.0.0.1]:2525" && "$(cat "$PF/verify_5dive")" == "$D reject_unverified_recipient" \
   && -e "$PF/transport_5dive.db" && -e "$PF/verify_5dive.db" ]] \
  && ok "B2 the maps send @$D to 127.0.0.1:2525 and refuse unknown names at RCPT (postmap run)" || bad "B2 maps" "$(cat "$PF"/*_5dive "$PF_LOG")"
grep -qx 'Environment=OAMAIL_MX_PORT=2525' "$PDROP" && grep -qx 'Environment=OAMAIL_MX_HOST=127.0.0.1' "$PDROP" \
  && [[ "$(ls "$PF"/main.cf.bak-5dive-* 2>/dev/null | wc -l)" == 1 ]] \
  && ok "B3 the mail server moves to 127.0.0.1:2525 (systemd drop-in); main.cf is saved first" || bad "B3 drop-in/backup" "$(cat "$PDROP" 2>&1; ls "$PF")"
cp "$PF/main.cf" "$W/main.after"; : >"$CTL_LOG"
fn _behind_postfix "$D"
cmp -s "$PF/main.cf" "$W/main.after" && [[ "$(wc -l <"$PF/transport_5dive")" == 1 && "$(ls "$PF"/main.cf.bak-5dive-* | wc -l)" == 1 && ! -s "$CTL_LOG" && "$OUT" == *"nothing to change"* ]] \
  && ok "B4 a second run changes nothing: no line twice, no backup, no reload" || bad "B4 rerun" "$OUT $(cat "$CTL_LOG")"

# The state main made by hand on exact-swallow (2026-12-04 22:35Z).
rm -rf "${PF:?}"/* "${W:?}/systemd"/*; mkdir -p "$(dirname "$PDROP")"
cat >"$PF/main.cf" <<EOF
myhostname = yurimatcha.example.org
mydestination = yurimatcha.example.org, localhost
relay_domains = $D
transport_maps = hash:$PF/transport_5dive
smtpd_recipient_restrictions = check_recipient_access hash:$PF/verify_5dive
EOF
echo "$D smtp:[127.0.0.1]:2525" >"$PF/transport_5dive"; echo "$D reject_unverified_recipient" >"$PF/verify_5dive"
touch "$PF/transport_5dive.db" "$PF/verify_5dive.db"
printf '[Service]\nEnvironment="OAMAIL_MX_PORT=2525" "OAMAIL_MX_HOST=127.0.0.1"\n' >"$W/systemd/5dive-mail.service.d/override.conf"
cp "$PF/main.cf" "$W/main.hand"; : >"$CTL_LOG"
fn _behind_postfix "$D"
cmp -s "$PF/main.cf" "$W/main.hand" && [[ ! -e "$PDROP" && ! -s "$CTL_LOG" && -z "$(ls "$PF"/main.cf.bak-5dive-* 2>/dev/null)" && "$OUT" == *"nothing to change"* ]] \
  && ok "B5 the state made by hand on exact-swallow is recognised as done: nothing written, nothing reloaded" || bad "B5 hand state" "$OUT $(cat "$CTL_LOG"; ls "$W/systemd/5dive-mail.service.d")"

echo "setup --5dive-app"
rm -rf "${PF:?}"/* "${W:?}/systemd"/*
SS_LINE='LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("exim4",pid=1,fd=3))' run server setup --5dive-app
[[ $RC == 3 && "$OUT" == *"another mail server on port 25 (exim4)"* && "$OUT" == *"Nothing was changed"* && "$OUT" != *"Installing"* \
   && ! -e "$W/etc/server.json" && -z "$(ls "$W/systemd")" ]] \
  && ok "S1 another mail server on port 25: refused in plain words before anything is installed" || bad "S1 other" "$RC $OUT"
# DIVE-10643: a postfix for this server's own mail (127.0.0.1:25 only) is no
# reason to refuse: the mail server takes port 25 on the box's other addresses.
# Here nothing answers (systemctl is a stand-in), so setup goes all the way to
# its receiving check and fails there, with postfix and its settings untouched.
echo 'inet_interfaces = loopback-only' >"$PF/main.cf"; cp "$PF/main.cf" "$W/main.local"
SS_LINE="${SS_POSTFIX/0.0.0.0:25/127.0.0.1:25}" run server setup --5dive-app
[[ $RC == 3 && "$OUT" != *"for its own mail only"* && "$OUT" == *"Installing"* && "$OUT" == *"takes no mail"* && -s "$W/etc/server.json" && -e "$W/etc/.daily-cap-50" \
   && ! -e "$PDROP" && ! -e "$PF/transport_5dive" ]] && cmp -s "$PF/main.cf" "$W/main.local" && ! grep -q 'reload postfix' "$CTL_LOG" \
  && ok "S2 a postfix for this server's own mail only: no refusal, no behind-postfix wiring, postfix left as it was" || bad "S2 local postfix" "$RC $OUT $(ls "$W/systemd"; cat "$CTL_LOG")"
rm -f "$PF/main.cf"

greeter oamail "220 $D ESMTP OpenAgent Mail"
CLA="$W/home/agent-max/.claude/CLAUDE.md"; COD="$W/home/agent-bo/.codex/AGENTS.md"
printf '# Max\nYou keep the books.\n' >"$CLA"; printf '# Bo\nYou answer the front desk.\n' >"$COD"; chown "$ME" "$CLA" "$COD"; chmod 640 "$CLA"
SS_LINE="$SS_POSTFIX" STUB_AGENTS="max bo" EMAIL_MX_BEHIND_PORT=$GPORT run server setup --5dive-app
[[ $RC == 0 && "$OUT" == *"comes in through it"* && "$OUT" == *"2 agents"* && -s "$W/systemd/5dive-mail.service" \
   && "$(sed -n 's/^relay_domains = //p' "$PF/main.cf")" == "$D" && "$(cat "$PF/transport_5dive")" == "$D smtp:[127.0.0.1]:$GPORT" \
   && "$(jq -r .address "$W/home/agent-max/.claude/channels/email/config.json")" == "max@$D" ]] \
  && grep -qx "reload postfix" "$CTL_LOG" \
  && ok "S3 postfix holds port 25: setup puts the mail server behind it, checks mail comes in, then gives the addresses" || bad "S3 behind postfix" "$RC $OUT $(cat "$CTL_LOG")"
# The order matters: the drop-in is there before the restart that reads it.
grep -qx "Environment=OAMAIL_MX_PORT=$GPORT" "$PDROP" \
  && [[ "$(grep -nx 'daemon-reload' "$CTL_LOG" | tail -1 | cut -d: -f1)" -lt "$(grep -nx 'restart 5dive-mail' "$CTL_LOG" | cut -d: -f1)" ]] \
  && ok "S3b the drop-in is in place (daemon-reload) before the mail server restarts" || bad "S3b order" "$(cat "$CTL_LOG")"

echo "the agent is told its address"
[[ "$(grep -c '5dive:email-address:begin' "$CLA")" == 1 ]] && grep -q "Your own email address is max@$D" "$CLA" && grep -q 'reply tool' "$CLA" \
  && head -2 "$CLA" | grep -q 'You keep the books' && [[ "$(stat -c '%a %U' "$CLA")" == "640 $ME" ]] \
  && ok "N1 Claude Code agent: one block in its CLAUDE.md with its address and how to answer; the rest, owner and mode kept" || bad "N1 claude" "$(cat "$CLA"; stat -c '%a %U' "$CLA")"
grep -q "Your own email address is bo@$D" "$COD" && grep -q 'starts with \[email\]' "$COD" && grep -q 'front desk' "$COD" \
  && ! grep -qs "bo@$D" "$W/home/agent-bo/.claude/CLAUDE.md" \
  && ok "N2 Codex agent: the block goes in ~/.codex/AGENTS.md, in Codex's words (an [email] turn is answered back)" || bad "N2 codex" "$(cat "$COD")"
run connect max --self-hosted
[[ $RC == 0 && "$(grep -c '5dive:email-address:begin' "$CLA")" == 1 && "$(grep -c 'Your own email address' "$CLA")" == 1 ]] \
  && ok "N3 connect again: still one block" || bad "N3 one block" "$RC $OUT $(cat "$CLA")"
grep -qx "restart max saw its address" "$STUB_LOG" \
  && ok "N4 the block is written before the restart that loads it" || bad "N4 restart" "$(cat "$STUB_LOG")"

# DIVE-11952: `agent restart` also starts an agent its owner stopped, and records
# it as wanted running. The nightly update runs this setup again on every agent.
echo "an agent its owner stopped stays stopped"
CFG="$W/home/agent-max/.claude/channels/email/config.json"; rm -f "$CFG"
STUB_OFF="max" SS_LINE="$SS_POSTFIX" STUB_AGENTS="max bo" EMAIL_MX_BEHIND_PORT=$GPORT run server setup --5dive-app
[[ $RC == 0 && "$(jq -r .address "$CFG")" == "max@$D" ]] && ! grep -q '^agent \(restart\|start\) max' "$STUB_LOG" \
  && ok "K1 setup saves a stopped agent's address and does not start it" || bad "K1 stopped" "$RC $OUT $(cat "$STUB_LOG")"
[[ "$(grep -cx 'agent restart bo' "$STUB_LOG")" == 1 ]] \
  && ok "K2 the running agent beside it is still restarted, once" || bad "K2 running" "$(cat "$STUB_LOG")"
STUB_FAILED="max" run connect max --self-hosted
[[ $RC == 0 ]] && ! grep -q '^agent restart' "$STUB_LOG" && ok "K3 a crashed agent is not started by email setup either" || bad "K3 failed" "$RC $OUT $(cat "$STUB_LOG")"
OFF="" ON=""
for c in "gate max send on" "allow max kim@example.com" "notices max booking.com" "cap max 7"; do
  read -ra argv <<<"$c"
  STUB_OFF="max" run "${argv[@]}"; [[ $RC == 0 ]] && ! grep -q '^agent restart' "$STUB_LOG" || OFF+=" [$c: $RC $OUT]"
  run "${argv[@]}"; [[ $RC == 0 ]] && grep -qx 'agent restart max' "$STUB_LOG" || ON+=" [$c: $RC $OUT]"
done
[[ -z "$OFF" ]] && ok "K4 gate, allow, notices and cap do not start a stopped agent" || bad "K4 settings, stopped" "$OFF"
[[ -z "$ON" ]] && ok "K5 the same four still restart a running one" || bad "K5 settings, running" "$ON"

HAD=$(grep -c '5dive:email-address:begin' "$CLA")
run disconnect max
[[ "$HAD" == 1 ]] && ! grep -q '5dive:email-address' "$CLA" && grep -q 'You keep the books' "$CLA" \
  && ok "N5 disconnect takes the block out and keeps the rest" || bad "N5 disconnect" "$RC $OUT $(cat "$CLA")"
# The agents given an address before the block existed (every one on exact-swallow).
_strip() { awk '/5dive:email-address:begin/{s=1;next} s&&/5dive:email-address:end/{s=0;next} !s' "$1" >"$1.t" && cat "$1.t" >"$1" && rm -f "$1.t"; }
_strip "$COD"
SS_LINE="$SS_POSTFIX" STUB_AGENTS="bo" EMAIL_MX_BEHIND_PORT=$GPORT run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"0 agent(s) got an address now, 1 had one already"* && "$OUT" != *"Installing"* ]] && grep -q "Your own email address is bo@$D" "$COD" \
  && ok "N6 the nightly --if-needed tells an agent that already had an address (no reinstall)" || bad "N6 backfill" "$RC $OUT $(cat "$COD")"

# An agent (say, talked into it by a mail) points its CLAUDE.md at a file only
# root may write. Neither connect nor disconnect may write through that link.
VICTIM="$W/victim"
printf 'root:only\n<!-- 5dive:email-address:begin -->\nold\n<!-- 5dive:email-address:end -->\n' >"$VICTIM"
chown root:root "$VICTIM"; chmod 644 "$VICTIM"; cp -p "$VICTIM" "$W/victim.orig"
mv "$CLA" "$CLA.real"; ln -s "$VICTIM" "$CLA"
run connect max --self-hosted; L_RC1=$RC; L_OUT1=$OUT
run disconnect max; L_RC2=$RC; L_OUT2=$OUT
[[ $L_RC1 == 0 && $L_RC2 == 0 && -L "$CLA" ]] && cmp -s "$VICTIM" "$W/victim.orig" \
  && [[ "$(stat -c '%U %a' "$VICTIM")" == "root 644" && "$L_OUT1" == *"is a link"* && "$L_OUT2" == *"is a link"* ]] \
  && ok "L1 CLAUDE.md is a link to a root-owned file: connect and disconnect leave that file byte-identical and the link alone" \
  || bad "L1 link" "$L_RC1 $L_RC2 $L_OUT1 $L_OUT2 $(ls -l "$CLA"; diff "$W/victim.orig" "$VICTIM")"
rm -f "$CLA"; mv "$CLA.real" "$CLA"

echo "receiving: down is never reported as done"
printf 'down\t127.0.0.1:2525\tanother program already holds port 2525\n' >"$W/spool/mx.state"
sed -i 's/OAMAIL_MX_PORT=.*/OAMAIL_MX_PORT=1/' "$PDROP"
SS_LINE="$SS_POSTFIX" STUB_AGENTS="max" EMAIL_MX_BEHIND_PORT=1 run server setup --5dive-app --if-needed
[[ $RC == 3 && "$OUT" == *"Installing"* && "$OUT" == *"takes no mail on 127.0.0.1:1 (another program already holds port 2525)"* && "$OUT" == *"No agent was given an address"* ]] \
  && ! grep -q '^agent config\|^agent restart' "$STUB_LOG" \
  && ok "R1 the mail server takes no mail: --if-needed does the whole setup, which then fails in words and gives no address" || bad "R1 not receiving" "$RC $OUT"
EMAIL_MX_BEHIND_PORT=$GPORT fn _behind_postfix "$D" >/dev/null
run server status
[[ "$OUT" == *"receiving:  ok (through this server's postfix on port 25)"* ]] && ok "R2 status: receiving ok, through postfix" || bad "R2 status ok" "$OUT"
sed -i "/^relay_domains/d" "$PF/main.cf"
run server status
[[ "$OUT" == *"receiving:  down: postfix on port 25 does not pass mail for @$D on. Fix: sudo 5dive email server setup --5dive-app"* ]] \
  && ok "R3 status: postfix no longer passes the name on -> receiving down, and the fix" || bad "R3 status unwired" "$OUT"
rm -rf "$W/systemd/5dive-mail.service.d"
run server status
[[ "$OUT" == *"receiving:  down: mail to @$D cannot come in (another program already holds port 2525). Fix: sudo 5dive email server setup --5dive-app"* ]] \
  && ok "R4 status: the mail server is not on its port -> receiving down, with the reason it logged" || bad "R4 status down" "$OUT"

echo "the real mail server, its port held by another program"
if [[ -d "$ROOT/email/node_modules/smtp-server" ]] && command -v node >/dev/null; then
  NODE=(node --experimental-strip-types --no-warnings)
  printf '{"domain":"example.com","agents":{}}' >"$W/m.json"
  mkdir -p "$W/m1" "$W/m2"
  greeter held "220 mx.example.org ESMTP Postfix"
  OAMAIL_CONFIG="$W/m.json" OAMAIL_SPOOL="$W/m1" OAMAIL_MX_HOST=127.0.0.1 OAMAIL_MX_PORT=$GPORT OAMAIL_SUB_PORT="$(free_port)" \
    "${NODE[@]}" "$ROOT/email/mailserver.ts" 2>"$W/m1.err" & PIDS+=($!)
  for _ in $(seq 50); do grep -q '^down' "$W/m1/mx.state" 2>/dev/null && break; sleep 0.1; done
  [[ "$(cut -f1,3 "$W/m1/mx.state" 2>/dev/null)" == "down	another program already holds port $GPORT" ]] \
    && grep -q "MX NOT listening on 127.0.0.1:$GPORT: another program already holds port $GPORT" "$W/m1/mail.log" \
    && ok "M1 the MX cannot listen: one plain line in the log and 'down' with the reason for status" || bad "M1 down" "$(cat "$W/m1/mx.state" "$W/m1/mail.log" "$W/m1.err" 2>&1)"
  P=$(free_port)
  OAMAIL_CONFIG="$W/m.json" OAMAIL_SPOOL="$W/m2" OAMAIL_MX_HOST=127.0.0.1 OAMAIL_MX_PORT=$P OAMAIL_SUB_PORT="$(free_port)" \
    "${NODE[@]}" "$ROOT/email/mailserver.ts" 2>"$W/m2.err" & PIDS+=($!)
  for _ in $(seq 50); do grep -q '^up' "$W/m2/mx.state" 2>/dev/null && break; sleep 0.1; done
  mkdir -p "$W/systemd/5dive-mail.service.d"; printf '[Service]\nEnvironment=OAMAIL_MX_PORT=%s\nEnvironment=OAMAIL_MX_HOST=127.0.0.1\n' "$P" >"$PDROP"
  [[ "$(cut -f1 "$W/m2/mx.state" 2>/dev/null)" == up ]] && fn _mx_receiving && [[ $RC == 0 ]] \
    && ok "M2 a free port: 'up', and status's probe knows the real server by its greeting" || bad "M2 up" "$RC $(cat "$W/m2/mx.state" "$W/m2.err" 2>&1)"

  # DIVE-10643: postfix on loopback only (teal-fox): the wildcard is taken, the
  # MX listens on each of the box's own outside addresses, and status says ok.
  OUTSIDE=$(ip -o addr show scope global 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4 }' | grep -v '^fe[89ab]' | head -1)
  if [[ -n "$OUTSIDE" ]]; then
    mkdir -p "$W/m3" "$W/m4" "$W/m5"
    greeter local "220 localhost ESMTP Postfix"; LP=$GPORT        # holds 127.0.0.1:$LP only
    OAMAIL_CONFIG="$W/m.json" OAMAIL_SPOOL="$W/m3" OAMAIL_MX_PORT=$LP OAMAIL_SUB_PORT="$(free_port)" \
      "${NODE[@]}" "$ROOT/email/mailserver.ts" 2>"$W/m3.err" & PIDS+=($!)
    for _ in $(seq 50); do grep -q '^up\|^down' "$W/m3/mx.state" 2>/dev/null && break; sleep 0.1; done
    ST3=$(cat "$W/m3/mx.state" 2>/dev/null)
    OH="$OUTSIDE"; [[ "$OH" == *:* ]] && OH="[$OH]"
    [[ "$(cut -f1 <<<"$ST3")" == up && " $(cut -f2 <<<"$ST3") " == *" $OH:$LP "* && "$ST3" != *127.0.0.1* && "$ST3" != *0.0.0.0* ]] \
      && grep -q "MX listening on .*$OH:$LP" "$W/m3/mail.log" \
      && ok "M3 127.0.0.1:$LP held by a local-only mail server: the MX listens on the box's own addresses ($(cut -f2 <<<"$ST3"))" || bad "M3 outside bind" "$ST3 $(cat "$W/m3/mail.log" "$W/m3.err" 2>&1)"
    OUT=$(EMAIL_MX_PORT=$LP bash -c 'source "$1"; _mx_greets "$2" "$3"' _ "$BIN" "$OUTSIDE" "$LP" 2>&1); G3=$?
    [[ $G3 == 0 && "$(head -c 200 "$W/g-local/log" 2>/dev/null)" == "" ]] \
      && ok "M3b a sender on the outside address meets this mail server, not the local one" || bad "M3b outside greeting" "$G3 $OUT"
    # Status reads the server's own word: ok, not "postfix does not pass mail".
    rm -rf "$W/systemd/5dive-mail.service.d"; cp "$W/m3/mx.state" "$W/spool/mx.state"
    printf '{"domain":"%s","agents":{},"signer":{"url":"x"}}' "$D" >"$W/etc/server.json"
    : >"$PF/main.cf"
    OUT=$(EMAIL_MX_PORT=$LP bash "$BIN" server status 2>&1)
    [[ "$OUT" == *"receiving:  ok (port 25)"* && "$OUT" != *"postfix"* ]] \
      && ok "M3c status with the MX up on the outside address: receiving ok" || bad "M3c status ok" "$(grep receiving <<<"$OUT")"
    # The teal-fox hand fix (a drop-in naming the address) reads ok too.
    mkdir -p "$W/systemd/5dive-mail.service.d"; printf '[Service]\nEnvironment=OAMAIL_MX_HOST=%s\n' "$OUTSIDE" >"$W/systemd/5dive-mail.service.d/hand.conf"
    OUT=$(EMAIL_MX_PORT=$LP bash "$BIN" server status 2>&1)
    [[ "$OUT" == *"receiving:  ok (port 25)"* ]] && ok "M3d the hand fix (OAMAIL_MX_HOST=<address> drop-in): receiving ok, not 'postfix does not pass mail'" || bad "M3d hand fix" "$(grep receiving <<<"$OUT")"
    rm -rf "$W/systemd/5dive-mail.service.d"
    # Down is still down: the server's state says down and nothing of ours greets.
    printf 'down\t0.0.0.0:%s\tanother program already holds port %s\n' "$LP" "$LP" >"$W/spool/mx.state"
    OUT=$(EMAIL_MX_PORT=$LP bash "$BIN" server status 2>&1)
    [[ "$OUT" == *"receiving:  down: mail to @$D cannot come in (another program already holds port $LP)"* ]] \
      && ok "M3e mx.state down (the local mail server answers on loopback): receiving down" || bad "M3e down" "$(grep receiving <<<"$OUT")"
    # A mail server on every address (postfix that takes outside mail): the MX
    # binds nothing at all (setup puts it behind postfix instead), and says down.
    greeter all "220 mx ESMTP Postfix" ::; AP=$GPORT
    OAMAIL_CONFIG="$W/m.json" OAMAIL_SPOOL="$W/m4" OAMAIL_MX_PORT=$AP OAMAIL_SUB_PORT="$(free_port)" \
      "${NODE[@]}" "$ROOT/email/mailserver.ts" 2>"$W/m4.err" & PIDS+=($!)
    for _ in $(seq 50); do grep -q '^up\|^down' "$W/m4/mx.state" 2>/dev/null && break; sleep 0.1; done
    [[ "$(cut -f1,3 "$W/m4/mx.state" 2>/dev/null)" == "down	another program already holds port $AP" ]] \
      && [[ "$(ss -Hltn "sport = :$AP" 2>/dev/null | wc -l)" == 1 ]] \
      && ok "M4 every address held (postfix on all interfaces): down, and no second listener on that port (no double bind)" || bad "M4 all held" "$(cat "$W/m4/mx.state"; ss -Hltn "sport = :$AP"; cat "$W/m4/mail.log")"
    # Nobody on the port: the MX takes the wildcard as before.
    P5=$(free_port)
    OAMAIL_CONFIG="$W/m.json" OAMAIL_SPOOL="$W/m5" OAMAIL_MX_PORT=$P5 OAMAIL_SUB_PORT="$(free_port)" \
      "${NODE[@]}" "$ROOT/email/mailserver.ts" 2>"$W/m5.err" & PIDS+=($!)
    for _ in $(seq 50); do grep -q '^up\|^down' "$W/m5/mx.state" 2>/dev/null && break; sleep 0.1; done
    [[ "$(cat "$W/m5/mx.state" 2>/dev/null)" == "up	0.0.0.0:$P5" ]] \
      && ok "M5 port free: the MX listens on 0.0.0.0 as before" || bad "M5 wildcard" "$(cat "$W/m5/mx.state" "$W/m5.err" 2>&1)"
  else
    bad "M3-M5 need an address other than loopback on this machine"
  fi
else
  bad "M1/M2 need the mail server's parts: cd email && bun install"
fi

echo "where mx.state says the MX is up (status, setup's receiving check)"
up_out() { printf '%b' "$1" >"$W/spool/mx.state"; bash -c 'source "$1"; _mx_up_outside' _ "$BIN" 2>/dev/null; }
U1=$(up_out 'up\t192.0.2.5:25 [2001:db8::5]:25\n'); U2=$(up_out 'up\t[2001:db8::5]:25\n'); U3=$(up_out 'up\t127.0.0.1:2525\n')
U4=$(up_out 'down\t0.0.0.0:25\tanother program already holds port 25\n'); U5=$(up_out 'up\t0.0.0.0:25\n'); U6=$(up_out 'up\t127.0.0.1:25\n')
[[ "$U1|$U2|$U3|$U4|$U5|$U6" == "192.0.2.5 25|2001:db8::5 25|||127.0.0.1 25|" ]] \
  && ok "U1 outside v4 first, v6 alone, behind postfix (none), down (none), the wildcard (probed on loopback), loopback :25 (none)" || bad "U1 mx.state" "$U1|$U2|$U3|$U4|$U5|$U6"

echo
echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
