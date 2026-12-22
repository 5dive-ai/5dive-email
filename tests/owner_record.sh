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
  "agent info") [[ "$3" == max ]] || exit 4; echo '{"ok":true,"data":{"name":"max","type":"claude","channels":"telegram"}}' ;;
  "people knock") # what a CLI with the store does; an older one refuses the word
    [[ -e "$STUB_NEW" && "$3" == store ]] || exit 2
    shift 3; for a in "$@"; do [[ "$a" == --* ]] || mkdir -p "$EMAIL_OWNER_DIR/$a/answers/email"; done ;;
esac
exit 0
STUB
chmod +x "$W/5dive"
export STUB_NEW="$W/new" EMAIL_5DIVE_BIN="$W/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" EMAIL_MAIL_OPT="$W/opt" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_OWNER_DIR="$W/owner"
# The caller's account comes from a passwd file the test writes; the constant has no env override.
echo 'agent-max:x:4242:4242::/home/agent-max:/bin/bash' >"$W/passwd"
mkdir -p "$W/plugin/bin"; cp "$ROOT"/email/*.ts "$W/plugin/" 2>/dev/null
sed "s#PASSWD_FILE=/etc/passwd#PASSWD_FILE=$W/passwd#" "$ROOT/email/bin/email" >"$W/plugin/bin/email"
BIN="$W/plugin/bin/email"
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

# The check that R3 can fail.
sed 's#^_eff() {.*#_eff() { cat "$(_cfg "$1")"; return; #' "$BIN" >"$W/plugin/bin/mutant"
printf 'EMAIL_PASSWORD=app-pw-1\n' >"$W/conn/email-max.env"; run connect max --address=$A --provider=google; edit '.approve_new=false'
[[ "$(st)" == '["on",'* && "$(BIN="$W/plugin/bin/mutant" st)" == '["off",'* ]] \
  && ok "R7 mutant: settings read from anywhere else are seen" || bad "R7 mutant" "$(st) / $(BIN="$W/plugin/bin/mutant" st)"

echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
