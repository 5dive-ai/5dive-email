#!/usr/bin/env bash
# DIVE-11546 — 50 mails a day reaches an agent on a 5dive.app address: a new one
# starts there, and a stored 20 (the old default and ceiling) becomes 50 once.
# Against a stubbed 5dive, as root like tests/cli.sh: sudo bash tests/dive11546.sh
# Every arm runs twice: settings in config.json (older CLI), and in the owner's record.
# Each M arm takes one line out of the plugin and expects the arm it guards to go red.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash $0" >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); echo "  ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL $1"; [[ -n "${2:-}" ]] && sed 's/^/       /' <<<"$2"; }
ME="${SUDO_USER:-root}"; unset SUDO_UID SUDO_GID SUDO_USER
cat >"$T/5dive" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "agent info") echo '{"ok":true,"data":{"name":"'"$3"'","type":"claude","channels":"telegram,email"}}' ;;
  "people knock") [[ "$STUB_STORE" == 1 && "$3" == store ]] || { echo "unknown knock command: $3" >&2; exit 2; }
    shift 3; [[ "$*" == --channel=email ]] && { echo "usage: 5dive people knock store <agent>... --channel=<plugin channel>" >&2; exit 2; }
    for a in "$@"; do [[ "$a" == --* ]] || mkdir -p "$EMAIL_OWNER_DIR/$a/answers/email"; done ;;
esac
exit 0
STUB
chmod +x "$T/5dive"
D=great-flint.5dive.app
mkdir -p "$T/plugin/bin"; cp "$ROOT"/email/*.ts "$T/plugin/"
# The caller's account and cgroup come from files the test writes, as in tests/owner_record.sh.
printf 'agent-new:x:4242:4242::/home/agent-new:/bin/bash\n' >"$T/passwd"
echo '0::/system.slice/system-5dive\x2dagent.slice/5dive-agent@new.service' >"$T/cgroup"
sed "s#^CGROUP_FILE=/proc/self/cgroup PASSWD_FILE=/etc/passwd #CGROUP_FILE=$T/cgroup PASSWD_FILE=$T/passwd #" "$ROOT/email/bin/email" >"$T/plugin/bin/email"
grep -q "^CGROUP_FILE=$T/cgroup" "$T/plugin/bin/email" || bad "0 the harness copy did not take its files"

box() {  # <store 0|1>: a box as the version before this one left it
  W=$(mktemp -d "$T/box.XXXX"); mkdir -p "$W/etc" "$W/spool" "$W/conn"
  export STUB_STORE="$1" STUB_LOG="$W/log" EMAIL_5DIVE_BIN="$T/5dive" EMAIL_CONNECTORS_DIR="$W/conn" AGENT_HOME_ROOT="$W/home" EMAIL_AGENT_USER="$ME"
  export EMAIL_MAIL_ETC="$W/etc" EMAIL_MAIL_SPOOL="$W/spool" EMAIL_MAIL_OPT="$W/opt" FIVE_LOCAL_ONLY_FILE="$W/local-only" EMAIL_OWNER_DIR="$W/owner"
  old twenty true 20; old five true 5; old zero true 0; old firm false 20; old liar true 20
  # firm and liar are on a mailbox of their own; liar wrote the 5dive.app flag into its own file.
  jq -n --arg d "$D" '{domain:$d, hostname:$d, signer:{api:"https://api.example.com", token_file:"/x"},
    agents:(["twenty","five","zero"] | map({key:., value:{}}) | from_entries)}' >"$W/etc/server.json"
}
old() {  # <agent> <signed_by_5dive> <daily_cap>
  local d="$W/home/agent-$1/.claude/channels/email"; mkdir -p "$d"
  jq -n --arg a "$1@example.com" --argjson s "$2" --argjson c "$3" '{address:$a, mode:"local", smtp:{}, daily_cap:$c} + (if $s then {signed_by_5dive:true} else {} end)' >"$d/config.json"
}
BIN="$T/plugin/bin/email"
run()  { OUT=$(bash "$BIN" "$@" 2>&1); RC=$?; }
seat() { OUT=$(SUDO_UID=4242 bash "$BIN" "$@" 2>&1); RC=$?; }
# What the agent's server runs on: the record when there is one, and config.json beside it.
cap()  { local c r; c=$(jq -r .daily_cap "$W/home/agent-$1/.claude/channels/email/config.json"); r="$W/owner/$1/email.json"
         if [[ -e "$r" ]]; then r=$(jq -r .settings.daily_cap "$r"); [[ "$r" == "$c" ]] || c="record $r, config $c"; fi; echo "$c"; }

# The arms, each a function that says what it saw; right is the word after its name.
a_twenty() { run status twenty; cap twenty; }                                        # 50
a_low()    { run status five; echo "$(cap five) $(cap zero)"; }                      # 5 0
a_firm()   { run status firm; cap firm; }                                            # 20
a_liar()   { run status liar; cap liar; }                                            # 20
a_later()  { run status twenty; run cap twenty 20; run status twenty; run connect twenty --self-hosted; run status twenty; cap twenty; }  # 20
a_new()    { run connect new --self-hosted; echo "$RC $(cap new)"; }                 # 0 50
a_over()   { run connect new --self-hosted; run cap new 60; run connect new --self-hosted; cap new; }   # 50
a_leave()  { run connect new --self-hosted; seat disconnect new; echo "$RC"; }       # 0
a_kept()   { run connect new --self-hosted; run cap new 20; seat disconnect new; echo "$RC $(cap new)"; }  # 10 20
arm() {  # <store> <arm>
  box "$1"; "a_$2"
}
want() { case "$1" in twenty|over) echo 50 ;; low) echo "5 0" ;; firm|liar|later) echo 20 ;; new) echo "0 50" ;; leave) echo 0 ;; kept) echo "10 20" ;; esac; }
say() { case "$1" in
  twenty) echo "a stored 20 on a 5dive.app address becomes 50" ;;
  low)    echo "a stored 5 stays 5, a stored 0 stays 0" ;;
  firm)   echo "an agent on its own mailbox keeps its 20" ;;
  liar)   echo "so does one that only claims the 5dive.app flag in its own file" ;;
  later)  echo "a 20 the owner sets after the raise stays 20, also over a reconnect" ;;
  new)    echo "a new agent on a 5dive.app address gets 50" ;;
  over)   echo "a connect never leaves it above 50" ;;
  leave)  echo "an agent on the usual 50 may disconnect itself" ;;
  kept)   echo "an owner's 20 is a lower limit: the agent cannot disconnect past it" ;;
esac; }
for s in 0 1; do
  (( s )) && echo "the owner's record in force" || echo "settings in config.json (older CLI)"
  for a in twenty low firm liar later new over leave kept; do
    got=$(arm "$s" "$a"); [[ "$got" == "$(want "$a")" ]] && ok "$s-$a $(say "$a")" || bad "$s-$a $(say "$a")" "wanted $(want "$a"), got $got"
  done
done

# The raise waits for the owner's records: one that could not be made yet is not skipped for good.
box 1; printf '#!/usr/bin/env bash\n[[ "$1 $2 $3 $4" == "people knock store twenty" ]] && exit 1\nexec "%s" "$@"\n' "$T/5dive" >"$W/5dive"; chmod +x "$W/5dive"
EMAIL_5DIVE_BIN="$W/5dive" run status five; m=$([[ -e "$W/etc/.daily-cap-50" ]] && echo yes || echo no); run status five
[[ "$m $(cap twenty) $(cap five)" == "no 50 5" ]] && ok "W1 a record that could not be made at first: raised once it is" || bad "W1 late record" "$m $(cap twenty) $(cap five) $OUT"

echo "mutants: each line taken out turns its arm red"
mutant() {  # <name> <arm> <sed expression>
  sed "$3" "$T/plugin/bin/email" >"$T/plugin/bin/mutant"
  cmp -s "$T/plugin/bin/email" "$T/plugin/bin/mutant" && { bad "$1 the mutation changed nothing"; return; }
  local got s red=1
  for s in 0 1; do got=$(BIN="$T/plugin/bin/mutant" arm "$s" "$2"); [[ "$got" != "$(want "$2")" ]] || red=0; done
  (( red )) && ok "$1 ($2 goes red: $got)" || bad "$1: $2 stayed green" "$got"
}
mutant "M1 no raise"                        twenty 's/^  _cap_raise$/  :/'
mutant "M2 raises any lower number"         low    's/\.signed_by_5dive == true and \.daily_cap == 20/.signed_by_5dive == true and .daily_cap < 50/'
mutant "M3 no mark: raised on every run"    later  's/^  : >"\$CAP_RAISED" ||.*/  :/'
mutant "M4 a new agent starts at 20"        new    's/^SIGNED_CAP=50 /SIGNED_CAP=20 /'
mutant "M5 no ceiling on connect"           over   's/(\[(\.daily_cap \/\/ \$n), \$n\] | min)/(.daily_cap \/\/ $n)/'
mutant "M6 disconnect still compares to 20" kept   's/\.daily_cap < 50/.daily_cap < 20/'
mutant "M7 every agent with a file"         liar   's/for ag in \$(jq -r .if \.signer.*/for ag in twenty five zero firm liar; do/'
# firm is guarded twice (root's list, and the flag): on root's list, the flag alone still keeps it.
flag() { box "$1"; jq '.agents.firm = {}' "$W/etc/server.json" >"$W/t" && cat "$W/t" >"$W/etc/server.json"; run status firm; cap firm; }
[[ "$(flag 0) $(flag 1)" == "20 20" ]] && ok "F1 without the 5dive.app flag a listed agent keeps its 20" || bad "F1 flag" "$(flag 0) $(flag 1)"
sed 's/\.signed_by_5dive == true and \.daily_cap == 20/.daily_cap == 20/' "$T/plugin/bin/email" >"$T/plugin/bin/mutant"
got=$(BIN="$T/plugin/bin/mutant"; echo "$(flag 0) $(flag 1)"); [[ "$got" == "50 50" ]] && ok "M8 without the flag check F1 goes red" || bad "M8" "$got"

echo "$PASS passed, $FAIL failed"
(( FAIL == 0 ))
