#!/bin/bash
# Behavioral tests for scripts/zoro-quota-alert.sh. The vnstat and curl
# binaries are stubbed; python3 stays real because the script's JSON parsing
# is part of what is being tested.
#
# vnstat returns every month it has recorded, and the current month is not
# necessarily first: right after a month rolls over the previous month is still
# in the array. The stub therefore emits records whose order and shape the test
# controls, with the current month taken from the real clock. The script itself
# matches an exact year and month pair, so it has no year-boundary arithmetic of
# its own; the previous month below only exists to build a stale record.
set -u
cd "$(dirname "$0")/.." || exit 1
SCRIPT="$PWD/scripts/zoro-quota-alert.sh"
pass=0
fail=0
ok() {
	echo "PASS: $*"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL: $*"
	fail=$((fail + 1))
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/state"

run_date=$(date +%Y-%m-%d)
cur_stamp=${run_date%-*}
cur_year=${cur_stamp%%-*}
cur_month=$((10#${cur_stamp##*-}))
if [ "$cur_month" -eq 1 ]; then
	prev_year=$((cur_year - 1))
	prev_month=12
else
	prev_year=$cur_year
	prev_month=$((cur_month - 1))
fi
# The third record only has to sit outside the current month, so its date is a
# constant two years back rather than another computed month: a derived value
# would need a year-rollover branch that no assertion could observe.
older_year=$((cur_year - 2))
older_month=6
other_month=$((cur_month + 1))
[ "$other_month" -gt 12 ] && other_month=1
cur_key=$(printf '%04d-%02d' "$cur_year" "$cur_month")
prev_key=$(printf '%04d-%02d' "$prev_year" "$prev_month")

cat >"$TMP/bin/vnstat" <<'EOF'
#!/bin/bash
# fake: VNSTAT_ORDER decides which records appear and in what order;
# VNSTAT_BYTES is the current month's rx+tx total.
printf '%s\n' "$*" >>"$TMP/vnstat.args"
case ${VNSTAT_MODE:-ok} in
empty) exit 0 ;;
nomonth)
	printf '{"interfaces":[{"traffic":{"month":[]}}]}'
	exit 0
	;;
nokey)
	printf '{"interfaces":[{"traffic":{}}]}'
	exit 0
	;;
garbage)
	printf 'not json'
	exit 0
	;;
esac
_total=${VNSTAT_BYTES:-0}
_rx=${VNSTAT_RX:-$((_total * 4 / 5))}
_tx=${VNSTAT_TX:-$((_total - _rx))}
_prev='{"date":{"year":'"$VNSTAT_PREV_YEAR"',"month":'"$VNSTAT_PREV_MONTH"'},"rx":'"${VNSTAT_PREV_BYTES:-0}"',"tx":0}'
_older='{"date":{"year":'"$VNSTAT_OLDER_YEAR"',"month":'"$VNSTAT_OLDER_MONTH"'},"rx":'"${VNSTAT_OLDER_BYTES:-0}"',"tx":0}'
_cur='{"date":{"year":'"$VNSTAT_CUR_YEAR"',"month":'"$VNSTAT_CUR_MONTH"'},"rx":'"$_rx"',"tx":'"$_tx"'}'
case ${VNSTAT_ORDER:-prev-first} in
prev-first)
	printf '{"interfaces":[{"traffic":{"month":[%s,%s]}}]}' "$_prev" "$_cur"
	;;
three)
	printf '{"interfaces":[{"traffic":{"month":[%s,%s,%s]}}]}' "$_older" "$_prev" "$_cur"
	;;
cur-first)
	printf '{"interfaces":[{"traffic":{"month":[%s,%s]}}]}' "$_cur" "$_prev"
	;;
only-prev)
	printf '{"interfaces":[{"traffic":{"month":[%s]}}]}' "$_prev"
	;;
only-cur)
	printf '{"interfaces":[{"traffic":{"month":[%s]}}]}' "$_cur"
	;;
nodate)
	printf '{"interfaces":[{"traffic":{"month":[{"rx":1,"tx":1},%s]}}]}' "$_cur"
	;;
dupcur)
	printf '{"interfaces":[{"traffic":{"month":[%s,{"date":{"year":'"$VNSTAT_CUR_YEAR"',"month":'"$VNSTAT_CUR_MONTH"'},"rx":950000000000,"tx":0}]}}]}' "$_cur"
	;;
wrongyear)
	printf '{"interfaces":[{"traffic":{"month":[{"date":{"year":'"$((VNSTAT_PREV_YEAR - 1))"',"month":'"$VNSTAT_CUR_MONTH"'},"rx":500000000000,"tx":0},%s]}}]}' "$_cur"
	;;
wrongmonth)
	printf '{"interfaces":[{"traffic":{"month":[{"date":{"year":'"$VNSTAT_CUR_YEAR"',"month":'"$VNSTAT_OTHER_MONTH"'},"rx":950000000000,"tx":0},%s]}}]}' "$_cur"
	;;
nobytes)
	printf '{"interfaces":[{"traffic":{"month":[{"date":{"year":'"$VNSTAT_CUR_YEAR"',"month":'"$VNSTAT_CUR_MONTH"'}}]}}]}'
	;;
esac
EOF
cat >"$TMP/bin/curl" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$TMP/curl.args"
echo "${CURL_CODE:-200}"
exit "${CURL_RC:-0}"
EOF
chmod +x "$TMP/bin/vnstat" "$TMP/bin/curl"

export TMP
export ZORO_QUOTA_CONF="$TMP/quota.conf"
export ZORO_QUOTA_STATE_DIR="$TMP/state"
export ZORO_QUOTA_LOG="$TMP/alert.log"
export VNSTAT_BYTES=0
export VNSTAT_CUR_YEAR="$cur_year"
export VNSTAT_CUR_MONTH="$cur_month"
export VNSTAT_PREV_YEAR="$prev_year"
export VNSTAT_PREV_MONTH="$prev_month"
export VNSTAT_PREV_BYTES=0
export VNSTAT_OLDER_YEAR="$older_year"
export VNSTAT_OLDER_MONTH="$older_month"
export VNSTAT_OLDER_BYTES=0
export VNSTAT_OTHER_MONTH="$other_month"
export PATH="$TMP/bin:/usr/local/bin:/usr/bin:/bin"

# Start a case from an empty page ledger and an empty level ledger, so every
# page count below describes that case only.
fresh() {
	if [ "$(date +%Y-%m-%d)" != "$run_date" ]; then
		echo "ABORT: the date rolled over mid-run; the remaining cases would compare different days"
		exit 2
	fi
	rm -f "$TMP/curl.args" "$TMP/alert.log" "$TMP/vnstat.args"
	rm -rf "$TMP/state"
	mkdir -p "$TMP/state"
}
pages() {
	if [ -e "$TMP/curl.args" ]; then
		grep -c 'title=' "$TMP/curl.args"
	else
		echo 0
	fi
}
level_of() {
	if [ -e "$TMP/state/level-$1" ]; then
		cat "$TMP/state/level-$1"
	else
		echo none
	fi
}
conf() {
	printf '%s\n' "$@" >"$ZORO_QUOTA_CONF"
	chmod 600 "$ZORO_QUOTA_CONF"
}

# --- missing config: silent success ---
fresh
rm -f "$ZORO_QUOTA_CONF"
bash "$SCRIPT"
rc=$?
if [ "$rc" -eq 0 ] && grep -q "no $ZORO_QUOTA_CONF" "$TMP/alert.log"; then
	ok "a missing config only logs"
else
	bad "a missing config: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- empty quota: silent success and no page ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB='
bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ] && [ "$(pages)" -eq 0 ] && grep -q 'QUOTA_GB unset' "$TMP/alert.log"; then
	ok "an empty quota is not an error and pages nothing"
else
	bad "an empty quota: rc=$rc pages=$(pages) log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- non-numeric quota: failure with its own wording ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=lots'
bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'QUOTA_GB not numeric' "$TMP/alert.log"; then
	ok "a non-numeric quota is refused with its own message"
else
	bad "a non-numeric quota: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- missing key: failure with its own wording ---
fresh
conf 'SENDKEY=' 'QUOTA_GB=1000'
bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'SENDKEY unset' "$TMP/alert.log"; then
	ok "a missing key is refused with its own message"
else
	bad "a missing key: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- below the ladder: no page and no stamp ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((700 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "none" ] &&
	[ ! -e "$TMP/state/sent-$run_date" ] &&
	grep -q -- '--json m' "$TMP/vnstat.args"; then
	ok "seventy percent sends nothing, stamps nothing, and asks for the month JSON"
else
	bad "seventy percent: pages=$(pages) level=$(level_of "$cur_key") vnstat=$(cat "$TMP/vnstat.args" 2>/dev/null)"
fi

# --- past 80: one page, the stamp records the level, the day is marked ---
fresh
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ] &&
	[ -e "$TMP/state/sent-$run_date" ] &&
	grep -q 'title=zoro VPS traffic 85% of monthly quota' "$TMP/curl.args"; then
	ok "eighty-five percent pages once, stamps level 80, and marks the day"
else
	bad "eighty-five percent: pages=$(pages) level=$(level_of "$cur_key") sent=$(ls "$TMP/state"/sent-* 2>/dev/null)"
fi

# --- exactly 80 percent is inside the first rung ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((800 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "exactly eighty percent pages at level 80"
else
	bad "exact eighty percent: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- exactly 95 percent is inside the second rung ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((950 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "95" ]; then
	ok "exactly ninety-five percent pages at level 95"
else
	bad "exact ninety-five percent: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- the month total is the sum of rx and tx, whatever the split ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_RX=$((100 * 1000000000)) VNSTAT_TX=$((750 * 1000000000)) \
	VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "an asymmetric rx/tx split is summed"
else
	bad "asymmetric split: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a month with only outbound traffic still counts ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_RX=0 VNSTAT_TX=$((850 * 1000000000)) \
	bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "tx-only traffic is counted"
else
	bad "tx-only: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a zero-byte month is quiet, not a broken pipeline ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_RX=0 VNSTAT_TX=0 bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ] && [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "none" ] &&
	[ ! -s "$TMP/alert.log" ]; then
	ok "a zero-byte month is below the ladder and writes no error"
else
	bad "zero-byte month: rc=$rc pages=$(pages) log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a stale previous month never drives the ladder ---
# The previous month is far over the threshold while the current month is not.
# Reading whichever record happens to come first would page here.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
VNSTAT_PREV_BYTES=$((1850 * 1000000000)) VNSTAT_BYTES=$((700 * 1000000000)) \
	bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 0 ] && [ "$(level_of "$prev_key")" = "none" ] &&
	[ "$(level_of "$cur_key")" = "none" ]; then
	ok "a stale previous month sets no level"
else
	bad "a stale previous month drove the ladder: pages=$(pages) prev=$(level_of "$prev_key") cur=$(level_of "$cur_key")"
fi

# --- the current month is found wherever it sits in the array ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
VNSTAT_ORDER=cur-first VNSTAT_BYTES=$((1700 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "the current month is read from the first record too"
else
	bad "current month first: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a three-month array still resolves to the current month ---
# This is the shape a real vnstat database reaches once it holds two earlier
# months. The earlier records carry more traffic than the current one, so an
# implementation that picks the largest record instead of the current month
# lands on level 95 instead of 80.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=three VNSTAT_OLDER_BYTES=$((950 * 1000000000)) \
	VNSTAT_PREV_BYTES=$((950 * 1000000000)) \
	VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "a three-month array still resolves to the current month"
else
	bad "three-month array: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a lone current-month record still drives the ladder ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=only-cur VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "a lone current-month record drives the ladder"
else
	bad "lone current month: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a record without a date does not hide the current month ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=nodate VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "a dateless record is skipped, not fatal"
else
	bad "dateless record: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a duplicated current month is counted once, never summed ---
# The two records are 850 GB and 950 GB: a single-record implementation lands on
# level 80 or 95, while a summing one reaches 1800 GB and level 100. Which
# record wins is an implementation choice, so both single outcomes are accepted.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=dupcur VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
case $(level_of "$cur_key") in
80 | 95)
	if [ "$(pages)" -eq 1 ]; then
		ok "a duplicated current month is counted once, not summed"
	else
		bad "duplicate current month paged $(pages) times"
	fi
	;;
*)
	bad "duplicate current month: level=$(level_of "$cur_key") pages=$(pages)"
	;;
esac

# --- the same month in the wrong year is not the current month ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=wrongyear VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "a matching month in the wrong year is ignored"
else
	bad "wrong-year record: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- the same year in a different month is not the current month ---
# This is the shape that a year-only match would wrongly accept, and unlike the
# previous-month cases it exists in every calendar month, January included.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=wrongmonth VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "a matching year in a different month is ignored"
else
	bad "wrong-month record: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a current-month record without byte counters is a broken measurement ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_ORDER=nobytes bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ "$(pages)" -eq 0 ] &&
	grep -q 'measurement pipeline broken' "$TMP/alert.log"; then
	ok "a record without byte counters fails loudly"
else
	bad "record without counters: rc=$rc pages=$(pages) log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a new month starts its own ladder ---
# The previous month already peaked at level 100; that stamp must not hold the
# current month down. The daily page stamp is keyed by date, not by month, so
# there is no previous-month equivalent to seed here.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
printf '%s\n' 100 >"$TMP/state/level-$prev_key"
VNSTAT_BYTES=$((1920 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "95" ]; then
	ok "a new month restarts the ladder regardless of the previous month"
else
	bad "new month restart: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a higher level the same day: the daily cap holds, the stamp stays put ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
printf '%s\n' 95 >"$TMP/state/level-$cur_key"
: >"$TMP/state/sent-$run_date"
VNSTAT_BYTES=$((2000 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "95" ] &&
	[ -e "$TMP/state/sent-$run_date" ]; then
	ok "the daily cap holds a same-day level jump and keeps both stamps"
else
	bad "daily cap: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- the same level on a new day is not paged again ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
printf '%s\n' 80 >"$TMP/state/level-$cur_key"
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "80" ] &&
	[ ! -e "$TMP/state/sent-$run_date" ]; then
	ok "the same level on a new day is not paged again"
else
	bad "repeated level: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a higher level on a new day: the ladder advances ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
printf '%s\n' 95 >"$TMP/state/level-$cur_key"
VNSTAT_BYTES=$((2000 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "100" ]; then
	ok "a higher level on a new day pages again"
else
	bad "new-day jump: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- lower level afterwards: no page ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
printf '%s\n' 100 >"$TMP/state/level-$cur_key"
VNSTAT_BYTES=$((900 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "100" ]; then
	ok "a lower level never pages again"
else
	bad "a lower level paged again: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a failed send never burns the level ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
CURL_RC=28 VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ "$(level_of "$cur_key")" = "none" ] &&
	[ -z "$(ls "$TMP/state"/sent-* 2>/dev/null)" ] &&
	grep -q 'page failed' "$TMP/alert.log"; then
	ok "a failed send leaves the state untouched"
else
	bad "failed send: rc=$rc level=$(level_of "$cur_key") log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- the retry after a failure still pages ---
rm -f "$TMP/curl.args"
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(pages)" -eq 1 ] && [ "$(level_of "$cur_key")" = "80" ]; then
	ok "the retry after a failure still pages"
else
	bad "retry after failure: pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- a non-200 answer is also a failure ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
CURL_CODE=500 VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ "$(level_of "$cur_key")" = "none" ] &&
	[ -z "$(ls "$TMP/state"/sent-* 2>/dev/null)" ] &&
	grep -q 'page failed' "$TMP/alert.log"; then
	ok "a non-200 answer leaves the state untouched"
else
	bad "non-200: rc=$rc level=$(level_of "$cur_key") log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a silent measurement pipeline is loud ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_MODE=empty bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'measurement pipeline broken' "$TMP/alert.log"; then
	ok "an empty pipeline is logged and fails"
else
	bad "empty pipeline: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_MODE=garbage bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'measurement pipeline broken' "$TMP/alert.log"; then
	ok "garbage output is logged and fails"
else
	bad "garbage output: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_MODE=nomonth bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ] && grep -q 'month record missing' "$TMP/alert.log"; then
	ok "a missing month record is logged"
else
	bad "missing month record: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a traffic object without a month key is treated the same way ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_MODE=nokey bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ] && grep -q 'month record missing' "$TMP/alert.log"; then
	ok "a month key that is absent is logged, not fatal"
else
	bad "absent month key: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- an array without the current month is treated as missing ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=2000'
VNSTAT_ORDER=only-prev \
	bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 0 ] && [ "$(pages)" -eq 0 ] && [ "$(level_of "$cur_key")" = "none" ] &&
	grep -q 'month record missing' "$TMP/alert.log"; then
	ok "a previous-month-only array pages nothing and stamps nothing"
else
	bad "previous-month-only: rc=$rc pages=$(pages) level=$(level_of "$cur_key")"
fi

# --- quota zero is refused ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=0'
bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'QUOTA_GB is zero' "$TMP/alert.log"; then
	ok "a zero quota is refused with a record"
else
	bad "zero quota: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a permissive conf mode is refused ---
fresh
printf 'SENDKEY=testkey\nQUOTA_GB=1000\n' >"$ZORO_QUOTA_CONF"
chmod 644 "$ZORO_QUOTA_CONF"
bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && grep -q 'refusing conf mode' "$TMP/alert.log"; then
	ok "a world-readable conf is refused"
else
	bad "world-readable conf: rc=$rc log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- a state directory that cannot be created fails loudly ---
# The script repairs the mode of an existing state directory, so the only way to
# reach its writability gate is a directory it cannot create at all. A regular
# file in the parent path blocks mkdir for every user, root included, which a
# read-only parent would not.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
blocker="$TMP/blocker"
: >"$blocker"
ZORO_QUOTA_STATE_DIR="$blocker/state" VNSTAT_BYTES=$((850 * 1000000000)) \
	bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ "$(pages)" -eq 0 ] &&
	grep -q 'state dir .* not writable' "$TMP/alert.log"; then
	ok "a state directory that cannot be created fails loudly instead of paging"
else
	bad "unwritable state: rc=$rc pages=$(pages) log=$(cat "$TMP/alert.log" 2>/dev/null)"
fi

# --- the exact 100 percent rung fires ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((1000 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if [ "$(level_of "$cur_key")" = "100" ] && [ "$(pages)" -eq 1 ]; then
	ok "the exact quota boundary pages at level 100"
else
	bad "exact quota boundary: level=$(level_of "$cur_key") pages=$(pages)"
fi

# --- the configured interface reaches vnstat ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000' 'IFACE=tailscale0'
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if grep -q -- '-i tailscale0' "$TMP/vnstat.args" && [ "$(pages)" -eq 1 ]; then
	ok "the configured interface reaches the measurement"
else
	bad "configured interface ignored: $(cat "$TMP/vnstat.args" 2>/dev/null) pages=$(pages)"
fi

# --- the page goes to the keyed ServerChan endpoint ---
# This case owns its run so the payload assertions below cannot pass on
# artifacts left behind by an earlier case.
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
if grep -q 'sctapi.ftqq.com/testkey.send' "$TMP/curl.args"; then
	ok "the page carries the key"
else
	bad "the page lost the key: $(head -1 "$TMP/curl.args" 2>/dev/null)"
fi

# --- the most recent page names the month it measured, with its numbers ---
if tail -n 1 "$TMP/curl.args" | grep -q "desp=.*$cur_key" &&
	tail -n 1 "$TMP/curl.args" | grep -qE 'total [0-9]+ GB / [0-9]+ GB \('; then
	ok "the latest page names the measured month and carries the numbers"
else
	bad "latest page month/numbers: $(tail -n 1 "$TMP/curl.args" 2>/dev/null)"
fi

# --- the request keeps its own timeout ---
if grep -q -- '--max-time 15' "$TMP/curl.args"; then
	ok "the delivery keeps its request timeout"
else
	bad "request timeout lost: $(head -1 "$TMP/curl.args" 2>/dev/null)"
fi

# --- the state directory and the log stay private ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
state_mode=$(stat -c %a "$TMP/state" 2>/dev/null)
log_mode=$(stat -c %a "$TMP/alert.log" 2>/dev/null)
if [ "$state_mode" = "700" ] && [ "$log_mode" = "600" ]; then
	ok "the state directory and the log stay private"
else
	bad "state/log modes: state=$state_mode log=$log_mode"
fi

# --- only a 200 counts as delivered ---
fresh
conf 'SENDKEY=testkey' 'QUOTA_GB=1000'
CURL_CODE=201 VNSTAT_BYTES=$((850 * 1000000000)) bash "$SCRIPT" >/dev/null 2>&1
rc=$?
if [ "$rc" -eq 1 ] && [ "$(level_of "$cur_key")" = "none" ]; then
	ok "a 201 answer is not counted as delivered"
else
	bad "201 answer: rc=$rc level=$(level_of "$cur_key")"
fi

# The month and day keys above were computed once at setup, while the script
# reads the clock at run time. A suite that straddles a boundary would compare
# two different dates, so say so instead of reporting stamps that were never
# comparable.
if [ "$(date +%Y-%m-%d)" != "$run_date" ]; then
	bad "the date rolled over during the run; the stamps above are not comparable"
fi

echo "RESULT: pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
