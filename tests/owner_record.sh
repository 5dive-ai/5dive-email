#!/usr/bin/env bash
# DIVE-11276 — the owner's email settings in OWNER_DIR/<agent>/email.json, against
# a stubbed 5dive. Runs as root, like tests/cli.sh: sudo bash tests/owner_record.sh
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [[ -n "${2:-}" ]] && sed 's/^/       /' <<<"$2"; }
ME="${SUDO_USER:-root}"; unset SUDO_UID SUDO_GID SUDO_USER
A=max@example.com; C=pat@example.org
mkdir -p "$W/home/agent-max/.claude" "$W/conn" "$W/etc" "$W/spool"
cat >"$W/5dive" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "agent info") [[ -e "$STUB_NEW.down" ]] && exit 1; [[ "$3" =~ ^(max|kim|lee|ada)$ ]] || exit 4
    ch=telegram; [[ "$3" == lee ]] && ch=telegram,email   # lee: a Microsoft sign-in, no secret with root
    echo '{"ok":true,"data":{"name":"'"$3"'","type":"claude","channels":"'"$ch"'"}}' ;;
  "people knock") # what a CLI with the store does; an older one refuses the word
    [[ -e "$STUB_NEW" && "$3" == store ]] || { echo "unknown knock command: $3 (file|answer)" >&2; exit 2; }
    shift 3; [[ "$*" == --channel=email ]] && { echo "usage: 5dive people knock store <agent>... --channel=<plugin channel>" >&2; exit 2; }
    for a in "$@"; do [[ "$a" == --* ]] || mkdir -p "$EMAIL_OWNER_DIR/$a/answers/email"; done ;;
esac
exit 0
STUB
chmod +x "$W/5dive"
export STUB_NEW="$W/new" EMAIL_5DIVE_BIN="$W/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" EMAIL_MAIL_OPT="$W/opt" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_OWNER_DIR="$W/owner"
# The caller's account and cgroup come from files the test writes; the constants have no env override.
printf 'agent-max:x:4242:4242::/home/agent-max:/bin/bash\nclaude:x:4243:4243::/home/claude:/bin/bash\n' >"$W/passwd"
cg() { printf '0::%s\n' "$1" >"$W/cgroup"; }; cg '/system.slice/system-5dive\x2dagent.slice/5dive-agent@max.service'
mkdir -p "$W/plugin/bin"; cp "$ROOT"/email/*.ts "$W/plugin/" 2>/dev/null
sed "s#^CGROUP_FILE=/proc/self/cgroup PASSWD_FILE=/etc/passwd #CGROUP_FILE=$W/cgroup PASSWD_FILE=$W/passwd #" "$ROOT/email/bin/email" >"$W/plugin/bin/email"
BIN="$W/plugin/bin/email"
grep -q "^CGROUP_FILE=$W/cgroup PASSWD_FILE=$W/passwd " "$BIN" || bad "R0 the harness copy did not take its files"
DIR="$W/home/agent-max/.claude/channels/email"; CFG="$DIR/config.json"; REC="$W/owner/max/email.json"
run()  { OUT=$(bash "$BIN" "$@" 2>&1); RC=$?; }
seat() { OUT=$(SUDO_UID=4242 bash "$BIN" "$@" 2>&1); RC=$?; }
st()   { FIVEDIVE_JSON_MODE=1 bash "$BIN" status max 2>/dev/null | jq -c '.data | [.gate,.inbound_gate,.sender_check,.daily_cap,.allowed]'; }
own()  { jq -cS '.settings' "$REC"; }
edit() { jq "$1" "$CFG" >"$W/t" && cat "$W/t" >"$CFG"; }
printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-max.env"

run connect max --address=$A --provider=google
run allow max $C; run cap max 30
[[ $RC == 0 && ! -e "$W/owner" && "$(st)" == "[\"on\",\"on\",\"on\",30,[\"$C\"]]" ]] \
  && ok "R1 an older CLI: no record is made, everything works from config.json as before" || bad "R1 old CLI" "$RC $OUT $(st) $(ls "$W/owner" 2>&1)"

seq -f 'someone-%g@example.org' 6000 | jq -R . | jq -sc '{known: ., approved: ["yes@example.net"], held: {"h1": {}}}' >"$DIR/state.json"
SUM=$(md5sum <"$DIR/state.json"); touch "$STUB_NEW"
# Beside max: lee is on email by Microsoft; ada never was, but has the same files.
for a in lee ada; do
  D="$W/home/agent-$a/.claude/channels/email"; mkdir -p "$D"
  jq '.approve_inbound = false' "$CFG" >"$D/config.json"; echo '{"known":["old@example.org"]}' >"$D/state.json"
done
touch "$STUB_NEW.down"; run status max; DOWN="$RC $(echo "$W"/owner/{.email-taken-over,*/email.json})"
MARK=$([[ -e "$W/owner/.email-taken-over" ]] && echo yes || echo no); rm "$STUB_NEW.down"
run status max
[[ $RC == 0 && "$(stat -c '%a %U' "$REC")" == "644 root" && "$(own)" == "{\"allowed\":[\"$C\"],\"daily_cap\":30}" && "$(jq '.known | length' "$REC")" == 5000 \
   && "$(jq -c '.known | index(["yes@example.net"]) != null' "$REC")" == true && "$(md5sum <"$DIR/state.json")" == "$SUM" ]] \
  && ok "R2 the update: the record starts with today's settings and everyone the agent already mails with; held mail is untouched" || bad "R2 migrate" "$RC $OUT $(own) $(jq '.known|length' "$REC")"

edit '.approve_new=false | .approve_inbound=false | .check_sender=false | .daily_cap=999 | .allowed=["@example.net"] | .trusted_authserv_id="mx.example.net"'
S=$(st); seat connect max --address=$A --provider=google; RC1=$RC; run gate max on
[[ "$S" == "[\"on\",\"on\",\"on\",30,[\"$C\"]]" && $RC1 == 0 && $RC == 0 && "$(own)" == "{\"allowed\":[\"$C\"],\"approve_new\":true,\"daily_cap\":30}" \
   && "$(jq -c '[.approve_inbound,.daily_cap,.allowed]' "$CFG")" == "[null,30,[\"$C\"]]" ]] \
  && ok "R3 with a record, the settings come from the record, also after a connect or an owner's change" || bad "R3 own file" "$S $RC1 $RC $(own) $(jq -c . "$CFG")"

run gate max inbound off; run allow max @example.net; run cap max 60
[[ "$(own)" == "{\"allowed\":[\"@example.net\",\"$C\"],\"approve_inbound\":false,\"approve_new\":true,\"daily_cap\":60}" && "$(jq -c '[.approve_inbound,.daily_cap]' "$CFG")" == '[false,60]' ]] \
  && ok "R4 the owner's change goes to the record, and to config.json for an older plugin" || bad "R4 owner" "$OUT $(own) $(jq -c . "$CFG")"

SUM=$(md5sum <"$REC"); N=0
for c in "gate max off" "gate max sender off" "allow max new@example.org" "cap max 61"; do
  # shellcheck disable=SC2086
  seat $c; [[ $RC != 0 && "$OUT" == *"only the owner can"* && "$(md5sum <"$REC")" == "$SUM" ]] && N=$((N + 1))
done
seat gate max inbound on; T1=$RC; seat cap max 10; T2=$RC; seat allow max @example.net --remove
[[ $N == 4 && $T1 == 0 && $T2 == 0 && $RC == 0 && "$(own)" == "{\"allowed\":[\"$C\"],\"approve_inbound\":true,\"approve_new\":true,\"daily_cap\":10}" ]] \
  && ok "R5 an agent loosens nothing in the record; tightening still works" || bad "R5 seat" "$N $T1 $T2 $RC $OUT $(own)"

run cap max 80; SUM=$(own)
seat disconnect max; RC1=$RC; printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-max.env"; seat connect max --address=$A --provider=google
S=$(own); run disconnect max
[[ $RC1 == 0 && "$S" == "$SUM" && $RC == 0 && ! -e "$REC" && -d "$W/owner/max/answers/email" ]] \
  && ok "R6 an agent's disconnect and connect leave the owner's settings; the owner's own disconnect clears them, not the answers" || bad "R6 disconnect" "$RC1 $RC $OUT $S / $SUM"

[[ "$DOWN" == "0 $W/owner/.email-taken-over $W/owner/max/email.json" && "$MARK" == no && -f "$W/owner/.email-taken-over" && "$(stat -c '%a %U' "$W/owner/.email-taken-over")" == "644 root" \
   && "$(jq -c '[.settings.approve_inbound,.known]' "$W/owner/lee/email.json")" == '[false,["old@example.org"]]' && ! -e "$W/owner/ada" ]] \
  && ok "R8 the update takes over only agents root knows to be on email, and is done only when each of them could be asked about" || bad "R8 proof" "$DOWN $(ls -AR "$W/owner")"

# R9: after the update an agent without a record starts from the defaults.
# What its own files say (every setting loosened) counts for nothing.
STRICT='["on","on","on",50,[]]'
loose() { # <agent>
  local d="$W/home/agent-$1/.claude/channels/email"; mkdir -p "$d"
  echo '{"address":"x@x.example","mode":"imap","smtp":{},"approve_new":false,"approve_inbound":false,"check_sender":false,"daily_cap":9999,"allowed":["@example.net"],"trusted_authserv_id":"mx.example.net","exchange":true,"free_domains":["example.net"]}' >"$d/config.json"
  echo '{"known":["k@example.net"],"approved":["a@example.net"]}' >"$d/state.json"
}
sta()  { FIVEDIVE_JSON_MODE=1 bash "$BIN" status "$1" 2>/dev/null | jq -c '.data | [.gate,.inbound_gate,.sender_check,.daily_cap,.allowed]'; }
rec()  { jq -cS . "$W/owner/$1/email.json" 2>&1; }
pw()   { printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-$1.env"; }
NONE='{"known":[],"settings":{}}'
arm() { # <name> <agent> <who connects: run|seat>
  local a="$2" s0 s1 rc1
  loose "$a"; seat status "$a"; s0="$(sta "$a") $([[ -e "$W/owner/$a/email.json" ]] && echo made)"
  seat gate "$a" on; loose "$a"; pw "$a"; "$3" connect "$a" --address=$A --provider=google; rc1=$RC; s1=$(sta "$a")
  [[ "$s0" == "$STRICT " && $rc1 == 0 && "$s1" == "$STRICT" && "$(rec "$a")" == "$NONE" ]] && ok "$1" || bad "$1" "$s0 / $rc1 $OUT / $s1 / $(rec "$a")"
}
arm "R9a never connected, then the owner's connect: default settings, nobody known" ada run
arm "R9b never connected, then its own connect: the same" kim seat
pw max; run connect max --address=$A --provider=google; run gate max off; mkdir -p "$W/spool/known"; echo '["k@example.net"]' >"$W/spool/known/max.json"
run disconnect max; [[ ! -e "$W/spool/known/max.json" ]] && ok "R9c the owner's disconnect also forgets who the mail server let through" || bad "R9c known"
arm "R9d after the owner's disconnect, then the owner's connect: the same" max run
run disconnect max
arm "R9e after the owner's disconnect, then its own connect: the same" max seat
loose zoe; pw zoe; run gate zoe off
[[ $RC == 4 && ! -e "$W/owner/zoe" ]] && ok "R9f no record: there is no email to change settings on" || bad "R9f" "$RC $OUT"
run disconnect max

# DIVE-11539: a team file's settings, made at hire before the agent has an address.
run gate max inbound off; r1=$RC; run notices max Booking.com airbnb.com; r2=$RC
[[ $r1 == 0 && $r2 == 0 && ! -e "$CFG" && "$(own)" == '{"approve_inbound":false,"notices":["airbnb.com","booking.com"]}' ]] \
  && ok "R11 before the address: the open door and the sites are in the owner's record" || bad "R11 ahead" "$r1 $r2 $OUT $(own)"
pw max; run connect max --address=$A --provider=google; run notices max airbnb.com --remove
[[ "$(jq -c '[.approve_inbound,.notices,.approve_new]' <<<"$(own)")" == '[false,["booking.com"],null]' && "$(st)" == '["on","off",'* ]] \
  && ok "R12 the connect keeps them, and nothing else is loosened" || bad "R12 kept" "$(own) $(st)"
seat gate max inbound off; r1=$RC; seat notices max evil.example; r2=$RC; run notices max gmail.com; r3=$RC; run gate ghost inbound off; r4=$RC
run disconnect max; seat gate max inbound off; r5=$RC; seat notices max evil.example; r6=$RC
[[ "$r1 $r2 $r3 $r4 $r5 $r6" == "10 10 3 4 10 10" && ! -e "$REC" && ! -e "$W/owner/ghost" ]] \
  && ok "R13 never by the agent, before or after; no mailbox provider; no agent of that name" || bad "R13 refused" "$r1 $r2 $r3 $r4 $r5 $r6"

# A team hired from the app is set up in a unit of its own, as claude (the CLI's _team_import_unit).
hire() { OUT=$(SUDO_UID="$1" bash "$BIN" gate max inbound off 2>&1); r1=$?; OUT+=$(SUDO_UID="$1" bash "$BIN" notices max booking.com airbnb.com 2>&1); r2=$?; }
cg /system.slice/5dive-owner-team-import-accommodation.service; hire 4243
[[ "$r1 $r2" == "0 0" && ! -e "$CFG" && "$(own)" == '{"approve_inbound":false,"notices":["airbnb.com","booking.com"]}' ]] \
  && ok "R14 the owner's hire from the app: the open door and the sites are in the owner's record" || bad "R14 owner's import" "$r1 $r2 $OUT $(own 2>&1)"
rm -f "$REC"; BAD=""
hire 4242; [[ "$r1 $r2" == "10 10" && ! -e "$REC" ]] || BAD+="an agent in the owner's unit: $r1 $r2 $OUT"$'\n'
for c in 5dive-team-import-x.service 5dive-team-import-5dive-owner-team-import-x.service 5dive-owner-team-import-.service x5dive-owner-team-import-x.service \
         5dive-owner-team-import-x.service/sub 5dive-owner-team-import-x.scope system-x.slice/5dive-owner-team-import-x.service ../user.slice/5dive-owner-team-import-x.service; do
  cg "/system.slice/$c"; hire 4243; [[ "$r1 $r2" == "10 10" && ! -e "$REC" ]] || BAD+="$c: $r1 $r2 $OUT"$'\n'
done
[[ -z "$BAD" ]] && ok "R15 not an agent in that unit, not an agent's own import, not a look-alike name" || bad "R15 refused" "$BAD"
rm -f "$REC"

# The check that R9 can fail: the takeover on every run, by the agent's own file.
sed -e 's#^  \[\[ -e "$OWNER_DONE" \]\] .*#  :#' -e 's#^    rc=0; _owner_proof .*#    rc=0#' "$BIN" >"$W/plugin/bin/mutant2"
loose max; BIN="$W/plugin/bin/mutant2" seat status max
[[ "$(rec max)" == *'"daily_cap":9999'* ]] && ok "R10 mutant: a second takeover is seen" || bad "R10 mutant" "$(rec max)"
rm -f "$REC"

# The check that R3 can fail.
sed 's#^_eff() {.*#_eff() { cat "$(_cfg "$1")"; return; #' "$BIN" >"$W/plugin/bin/mutant"
printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-max.env"; run connect max --address=$A --provider=google; edit '.approve_new=false'
[[ "$(st)" == '["on",'* && "$(BIN="$W/plugin/bin/mutant" st)" == '["off",'* ]] \
  && ok "R7 mutant: settings read from anywhere else are seen" || bad "R7 mutant" "$(st) / $(BIN="$W/plugin/bin/mutant" st)"

echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
