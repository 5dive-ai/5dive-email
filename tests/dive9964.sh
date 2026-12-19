#!/usr/bin/env bash
# DIVE-9964 — `server setup --5dive-app --detach` runs setup as a background
# job and `server setup --status` says how far it got. The app's Turn on ran
# setup through one request; on a box with 36 agents (each restarts once to
# take its address, ~9 s) the request died at the proxy with HTTP 502 while
# setup went on. Runs as root, like tests/cli.sh: sudo bash tests/dive9964.sh
#
# systemd-run and systemctl are stand-ins: systemd-run starts the job in the
# background with the env it was given (--setenv), and systemctl says the job's
# unit is active while that job runs. 5dive is a stand-in that snapshots the
# job's file on every call, so each arm grades what the job wrote mid-run.
set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/email/bin/email"
W=$(mktemp -d); chmod 755 "$W"; PIDS=()
trap '(( ${#PIDS[@]} )) && kill "${PIDS[@]}" 2>/dev/null; rm -rf "$W"' EXIT
PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [[ -n "${2:-}" ]] && sed 's/^/       /' <<<"$2"; }
ME="${SUDO_USER:-root}"
D=great-flint.5dive.app
JOB="$W/state/email-setup.json"

mkdir -p "$W/conn" "$W/etc" "$W/spool" "$W/systemd/5dive-mail.service.d" "$W/opt" "$W/snap"
for a in max bo kim; do mkdir -p "$W/home/agent-$a/.claude"; done
chown -R "$ME" "$W/home"

cat >"$W/5dive" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
# What the job's file said while this agent was being given its address.
[[ -n "${3:-}" && -r "$EMAIL_SETUP_JOB" ]] && cp "$EMAIL_SETUP_JOB" "$SNAP/$3.json"
case "$1 $2" in
  "agent info") printf '{"ok":true,"data":{"name":"%s","type":"claude","channels":"telegram"}}\n' "$3" ;;
  "agent restart") sleep "${STUB_SLOW:-0}" ;;
  "agent list") printf '{"ok":true,"data":[%s]}\n' "$(for a in ${STUB_AGENTS:-}; do printf '{"name":"%s"}' "$a"; done | sed 's/}{/},{/g')" ;;
esac
exit 0
STUB
# systemd-run: logged; the command runs in the background with --setenv's env, its unit "active" until it ends.
cat >"$W/systemd-run" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$RUN_LOG"
envs=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --setenv=*) envs+=("${1#--setenv=}"); shift ;;
    -p) shift 2 ;;
    -*) shift ;;
    *) break ;;
  esac
done
[[ "${RUN_REFUSE:-0}" == 1 ]] && exit 1
touch "$UNIT_ON"
( env "${envs[@]}" "$@" >/dev/null 2>&1; rm -f "$UNIT_ON" ) </dev/null >/dev/null 2>&1 &
exit 0
STUB
# systemctl: the setup unit is active while its job runs; the mail server is up (MAIL_DOWN=1: it is not).
cat >"$W/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$CTL_LOG"
if [[ "$1" == is-active ]]; then
  [[ "$*" == *5dive-email-setup* ]] && { [[ -e "$UNIT_ON" ]]; exit; }
  [[ "${MAIL_DOWN:-0}" == 1 ]] && exit 3
fi
exit 0
STUB
printf '#!/usr/bin/env bash\nexit 0\n' >"$W/ss"
printf '#!/usr/bin/env bash\nexit 1\n' >"$W/ufw"
printf '#!/usr/bin/env bash\necho "$*" >>"%s"\nprintf "%%s" "$CURL_ANSWER"\n' "$W/curl.log" >"$W/curl"
chmod +x "$W"/{5dive,systemd-run,systemctl,ss,ufw,curl}
printf 'CONNECTORD_TOKEN=t\n' >"$W/conn.env"

export STUB_LOG="$W/5dive.log" CTL_LOG="$W/ctl.log" RUN_LOG="$W/run.log" UNIT_ON="$W/unit-on" SNAP="$W/snap"
export EMAIL_5DIVE_BIN="$W/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_NO_FILTERS=1
export EMAIL_SYSTEMD_DIR="$W/systemd" EMAIL_SS="$W/ss" EMAIL_UFW="$W/ufw" EMAIL_SYSTEMCTL="$W/systemctl" EMAIL_MAIL_OPT="$W/opt"
export EMAIL_CURL="$W/curl" EMAIL_APP_NAME_FILE="$W/none" EMAIL_API_BASE_FILE="$W/none" EMAIL_CONNECTORD_ENV="$W/conn.env"
export EMAIL_SYSTEMD_RUN="$W/systemd-run" EMAIL_SETUP_JOB="$JOB" EMAIL_SEND_PROBE_HOSTS="127.0.0.1:1" EMAIL_SEND_PROBE_TIMEOUT=1
export CURL_ANSWER="{\"domain\":\"$D\"}" EMAIL_MX_WAIT=1 STUB_AGENTS="max bo kim"
run() { : >"$STUB_LOG"; : >"$CTL_LOG"; : >"$RUN_LOG"; OUT=$(bash "$BIN" "$@" 2>&1); RC=$?; }
status() { OUT=$(bash "$BIN" server setup --status 2>&1); RC=$?; }
# Until the job's unit is gone (at most 30 s).
wait_job() { for _ in $(seq 300); do [[ -e "$UNIT_ON" ]] || return 0; sleep 0.1; done; return 1; }

# The mail server is "on" for $D: a stand-in greets as OpenAgent Mail on its port.
python3 "$ROOT/tests/greeter.py" "220 $D ESMTP OpenAgent Mail" "$W/gport" "$W/glog" >/dev/null 2>&1 & PIDS+=($!)
for _ in $(seq 50); do [[ -s "$W/gport" ]] && break; sleep 0.1; done
printf '[Service]\nEnvironment=OAMAIL_MX_PORT=%s\nEnvironment=OAMAIL_MX_HOST=127.0.0.1\n' "$(cat "$W/gport")" >"$W/systemd/5dive-mail.service.d/t.conf"
jq -n --arg d "$D" '{domain:$d, hostname:$d, agents:{}, signer:{api:"https://api.5dive.com", token_file:"/x"}}' >"$W/etc/server.json"

echo "status with no job"
status
[[ $RC == 0 && "$OUT" == "setup: none" ]] && ok "J1 --status before any job: setup: none, exit 0" || bad "J1 none" "$RC $OUT"
OUT=$(bash "$BIN" server setup --status --5dive-app 2>&1); RC=$?
[[ $RC == 2 ]] && ok "J1b --status takes nothing else" || bad "J1b status args" "$RC $OUT"

echo "--detach: refusals stay in the foreground"
run server setup --domain=example.com --detach
[[ $RC == 2 && "$OUT" == *"--detach goes with --5dive-app"* && ! -s "$RUN_LOG" ]] && ok "J2 --detach without --5dive-app is refused, nothing started" || bad "J2 detach alone" "$RC $OUT"
CURL_ANSWER='{"domain":null,"sending":"no_name"}' run server setup --5dive-app --if-needed --detach
[[ $RC == 4 && "$OUT" == *"no mail address name yet"* && ! -s "$RUN_LOG" && ! -e "$JOB" ]] \
  && ok "J3 no name for the server: refused in words at once (exit 4), no job started" || bad "J3 no name" "$RC $OUT $(cat "$RUN_LOG")"
cp "$W/etc/server.json" "$W/server.keep"
jq '.domain = "example.com" | del(.signer) | .dkim = {selector:"oa1", key:"/k"}' "$W/server.keep" >"$W/etc/server.json"
run server setup --5dive-app --if-needed --detach
[[ $RC == 0 && "$OUT" == *"mail is on example.com"*"left as it is"* && ! -s "$RUN_LOG" ]] \
  && ok "J4 the owner's own-domain mail: left as it is, said at once, no job" || bad "J4 own domain" "$RC $OUT"
cp "$W/server.keep" "$W/etc/server.json"

echo "--detach: the job, its progress, a second tap"
T0=$(date +%s%N)
STUB_SLOW=1 run server setup --5dive-app --if-needed --detach
MS=$(( ($(date +%s%N) - T0) / 1000000 ))
[[ $RC == 0 && "$OUT" == "setup: running"* && $MS -lt 2500 ]] && ok "J5 returns at once (${MS} ms, the job takes 3 s): setup: running" || bad "J5 detach" "$RC ${MS}ms $OUT"
R=$(cat "$RUN_LOG")
[[ "$R" == *"--unit=5dive-email-setup"* && "$R" == *"--collect"* && "$R" == *"RuntimeMaxSec=3600"* && "$R" == *"--setenv=EMAIL_SETUP_IN_JOB=1"* \
   && "$R" == *"email/bin/email server setup --5dive-app --if-needed" && "$R" != *--detach* ]] \
  && ok "J6 the job is its own transient unit (bounded, collected), running the same setup without --detach" || bad "J6 unit" "$R"
STUB_SLOW=1 run server setup --5dive-app --if-needed --detach
[[ $RC == 0 && "$OUT" == "setup: running"*"already running"* && ! -s "$RUN_LOG" ]] && ok "J7 a second tap while it runs joins that job, starts none" || bad "J7 join" "$RC $OUT $(cat "$RUN_LOG")"
status
[[ $RC == 0 && "$OUT" == "setup: running"* ]] && ok "J8 --status while it runs: setup: running" || bad "J8 running" "$RC $OUT"
wait_job || bad "J9 the job did not end in 30 s"
status
[[ $RC == 0 && "$OUT" == $'setup: done\nagents: 3 of 3' ]] && ok "J9 --status once it ended: setup: done, agents: 3 of 3" || bad "J9 done" "$RC $OUT"
n=0; for a in max bo kim; do [[ "$(jq -r .address "$W/home/agent-$a/.claude/channels/email/config.json" 2>/dev/null)" == "$a@$D" ]] && n=$((n + 1)); done
[[ $n == 3 ]] && ok "J10 every agent got its address from the job" || bad "J10 addresses" "$n of 3"
[[ "$(jq -c '[.state,.done,.total]' "$SNAP/max.json" 2>/dev/null)" == '["running",0,3]' \
   && "$(jq -c '[.state,.done,.total]' "$SNAP/bo.json" 2>/dev/null)" == '["running",1,3]' \
   && "$(jq -c '[.state,.done,.total]' "$SNAP/kim.json" 2>/dev/null)" == '["running",2,3]' ]] \
  && ok "J11 mid-run the job's file counted up (0, 1, 2 of 3 while each agent took its address)" || bad "J11 progress" "$(cat "$SNAP"/*.json 2>/dev/null)"
[[ "$(stat -c %a "$JOB")" == 644 ]] && ok "J12 the job's file is world-readable (the status needs no secret)" || bad "J12 mode" "$(stat -c %a "$JOB")"

echo "--detach: a job that fails, a job that was killed"
rm -rf "${SNAP:?}"/*; rm -f "$W/etc/server.json"; : >"$W/opt-blocker"
MAIL_DOWN=1 EMAIL_MAIL_OPT="$W/opt-blocker/opt" run server setup --5dive-app --if-needed --detach
[[ $RC == 0 && "$OUT" == "setup: running"* ]] && ok "J13 the full setup (mail not on yet) also starts as a job" || bad "J13 start" "$RC $OUT"
wait_job || bad "J14 the job did not end in 30 s"
status
[[ $RC == 0 && "$OUT" == "setup: failed"*"problem: "?* && "$OUT" != *"stopped before it finished"* ]] && ok "J14 the job failed: --status says failed, with the box's own words" || bad "J14 failed" "$RC $OUT $(cat "${JOB%.json}.log")"
jq '.state = "running"' "$JOB" >"$W/j" && cat "$W/j" >"$JOB"; rm -f "$UNIT_ON"
status
[[ "$OUT" == "setup: failed"*"stopped before it finished"* ]] && ok "J15 still \"running\" with no unit (a restart, its time bound): read as failed" || bad "J15 killed" "$OUT"
RUN_REFUSE=1 run server setup --5dive-app --if-needed --detach
[[ $RC == 3 && "$OUT" == *"could not start the setup in the background"* ]] && { status; [[ "$OUT" == "setup: failed"* ]]; } \
  && ok "J16 systemd-run refuses: exit 3 in words, and --status says failed" || bad "J16 refuse" "$RC $OUT"

echo "DIVE-10115: mail on one of 5dive's own domains moves to the box's free name"
# wavy-bloom (olivia's QA box) was set up on wavy-bloom.5dive.com before DIVE-9825 refused it:
# the app listed «records to add at your domain» there, which no owner can add, and nothing from
# it could reach an outside address. --if-needed left it as it is, so no tap ever moved it.
OLD=wavy-bloom.5dive.com
cfg() { printf '%s/home/agent-%s/.claude/channels/email/config.json' "$W" "$1"; }
legacy() {
  rm -f "$JOB" "$UNIT_ON"; rm -rf "${SNAP:?}"/*
  jq -n --arg d "$OLD" '{domain:$d, hostname:("mail." + $d), agents:{max:{maildir:"/x"}}, dkim:{selector:"oa1", key:"/k"}}' >"$W/etc/server.json"
  for a in max bo kim; do rm -f "$(cfg "$a")"; mkdir -p "$(dirname "$(cfg "$a")")"; done
  jq -n --arg a "max@$OLD" '{address:$a, name:"Max", mode:"local", maildir:"/x", smtp:{host:"127.0.0.1", port:587, user:$a, pass:"p"}, allowed:["ann@firm.com"]}' >"$(cfg max)"
  jq -n '{address:"bo@gmail.com", name:"Bo", mode:"imap", imap:{host:"imap.gmail.com"}, smtp:{host:"smtp.gmail.com"}}' >"$(cfg bo)"
  chown -R "$ME" "$W/home"
}
legacy
run server setup --5dive-app --if-needed --detach
[[ $RC == 0 && "$OUT" == "setup: running"* && "$OUT" != *"left as it is"* && -s "$RUN_LOG" ]] \
  && ok "L1 Turn on (--if-needed --detach) on a box whose mail is on $OLD starts the move, not «left as it is»" || bad "L1 detach" "$RC $OUT"
wait_job || bad "L2 the job did not end in 30 s"
status
[[ "$OUT" == "setup: done"* ]] && ok "L2 the move ran as the background job: setup: done" || bad "L2 job" "$OUT $(cat "${JOB%.json}.log" 2>/dev/null)"
[[ "$(jq -r '.domain' "$W/etc/server.json")" == "$D" ]] && jq -e '.signer and (.dkim | not)' "$W/etc/server.json" >/dev/null \
  && ok "L3 the server is on $D now, signed by 5dive, no DKIM key of its own" || bad "L3 server" "$(cat "$W/etc/server.json")"
[[ "$(jq -r .address "$(cfg max)")" == "max@$D" && "$(jq -c .allowed "$(cfg max)")" == '["ann@firm.com"]' ]] \
  && ok "L4 an agent whose address was on $OLD moves to max@$D and keeps its settings" || bad "L4 max" "$(cat "$(cfg max)")"
[[ "$(jq -r .address "$(cfg kim)")" == "kim@$D" ]] && ok "L5 an agent with no address gets kim@$D" || bad "L5 kim" "$(cat "$(cfg kim)" 2>&1)"
[[ "$(jq -r '.address + " " + .mode' "$(cfg bo)")" == "bo@gmail.com imap" ]] && ok "L6 an agent on its own Gmail keeps it" || bad "L6 bo" "$(cat "$(cfg bo)")"
grep -q "Mail moved from $OLD to $D. 2 agent(s) have their address there now, 1 kept their own." "${JOB%.json}.log" \
  && ok "L7 the job says what moved, in words" || bad "L7 words" "$(cat "${JOB%.json}.log")"
legacy
run server setup --5dive-app --if-needed
[[ $RC == 0 && "$(jq -r .address "$(cfg max)")" == "max@$D" && "$OUT" == *"Mail moved from $OLD to $D"* ]] \
  && ok "L8 the same move in the foreground (a plugin run with no job, a new agent's call)" || bad "L8 foreground" "$RC $OUT"
run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" != *moved* && "$(jq -r .address "$(cfg max)")" == "max@$D" ]] \
  && ok "L9 run again: nothing more moves (the server is on $D now)" || bad "L9 again" "$RC $OUT"
jq --arg d "ai.firm.com" '.domain = $d | del(.signer) | .dkim = {selector:"oa1", key:"/k"}' "$W/etc/server.json" >"$W/j" && cat "$W/j" >"$W/etc/server.json"
run server setup --5dive-app --if-needed --detach
[[ $RC == 0 && "$OUT" == *"mail is on ai.firm.com: left as it is."* && ! -s "$RUN_LOG" ]] \
  && ok "L10 the owner's own domain (ai.firm.com) is still left as it is" || bad "L10 own" "$RC $OUT"

echo "DIVE-11008: the mail server greets with the IP's own reverse DNS name, not the box's 5dive name"
# teal-fox intrusion: the IP's reverse DNS was teal-fox.5dive.app, which named the box to anyone
# holding its IP. 5dive keeps the provider's own name on the IP now and says it as `helo`.
# These arms run the whole setup (this file installs for real), so server.json is what is graded.
HELO=static.4.2.0.192.clients.your-server.de
signed() { jq -n --arg d "$D" --arg h "$1" '{domain:$d, hostname:$h, agents:{}, signer:{api:"https://api.5dive.com", token_file:"/x"}}' >"$W/etc/server.json"; }
host() { jq -r .hostname "$W/etc/server.json" 2>/dev/null; }
rm -f "$W/etc/server.json"
CURL_ANSWER="{\"domain\":\"$D\"}" run server setup --5dive-app
[[ $RC == 0 && "$(host)" == "$D" ]] && ok "H1 an API that says no helo (an older one): the server greets with its domain, as before" || bad "H1 no helo" "$RC $OUT $(cat "$W/etc/server.json" 2>&1)"
rm -f "$W/etc/server.json"
CURL_ANSWER="{\"domain\":\"$D\",\"helo\":\"$HELO\"}" run server setup --5dive-app
[[ $RC == 0 && "$(host)" == "$HELO" && "$(jq -r .domain "$W/etc/server.json")" == "$D" ]] && grep -qx "Environment=OAMAIL_CONFIG=$W/etc/server.json" "$W/systemd/5dive-mail.service" \
  && ok "H2 the API's helo (the provider's reverse DNS name) is what the server greets with; addresses keep $D" || bad "H2 helo" "$RC $OUT $(cat "$W/etc/server.json" 2>&1)"
for h in teal-fox.5dive.app mail.5dive.com localhost 'a b.example' 'x;rm.example' ''; do
  rm -f "$W/etc/server.json"
  CURL_ANSWER="$(jq -nc --arg d "$D" --arg h "$h" '{domain:$d, helo:$h}')" run server setup --5dive-app
  [[ $RC == 0 && "$(host)" == "$D" ]] && ok "H3 helo '$h' is never greeted with: the domain instead" || bad "H3 helo $h" "$RC $OUT $(cat "$W/etc/server.json" 2>&1)"
done
signed "$D"
CURL_ANSWER="{\"domain\":\"$D\",\"helo\":\"$HELO\"}" run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"Installing OpenAgent Mail"* && "$(host)" == "$HELO" ]] && grep -qx 'restart 5dive-mail' "$CTL_LOG" \
  && ok "H4 a box set up before greets with its 5dive name: the nightly --if-needed sets it up again on the helo and restarts the server" || bad "H4 helo change" "$RC $OUT $(cat "$W/etc/server.json")"
CURL_ANSWER="{\"domain\":\"$D\",\"helo\":\"$HELO\"}" run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" != *"Installing"* && "$(host)" == "$HELO" ]] && ! grep -q '^restart 5dive-mail' "$CTL_LOG" \
  && ok "H5 run again: already greeting with the helo, nothing reinstalled or restarted" || bad "H5 again" "$RC $OUT"
CURL_ANSWER="{\"domain\":\"$D\"}" run server setup --5dive-app --if-needed
[[ $RC == 0 && "$OUT" == *"Installing OpenAgent Mail"* && "$(host)" == "$D" ]] \
  && ok "H6 the API stops saying a helo: --if-needed goes back to greeting with the domain" || bad "H6 back" "$RC $OUT"

echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
