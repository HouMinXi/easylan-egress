#!/bin/bash
# Run the real installer up to the first package-manager call. Then run the
# installed DNS writer with the configuration left by the installer.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for tool in bwrap unshare nft ip jq timeout; do
	if ! command -v "$tool" >/dev/null; then
		printf 'SKIP: router installer lab requires %s\n' "$tool"
		exit 2
	fi
done
if ! unshare -Urn true 2>/dev/null; then
	printf 'SKIP: private user and network namespaces are unavailable\n'
	exit 2
fi

in_lab() {
	local scenario=$1 mode=$2 session=$3 ns host scratch conf wd expected other rc
	local writer_rc selection families before after identity
	for ns in net pid mnt; do
		host=HOST_${ns^^}
		[[ $(readlink "/proc/self/ns/$ns") != "${!host:?}" ]] || exit 80
	done
	[[ $(ip -j link show | jq -r '.[].ifname') == lo ]] || exit 80
	[[ $(ip -j route show) == '[]' && $(ip -6 -j route show) == '[]' ]] || exit 80
	[[ $(nft -j list tables | jq '[.nftables[] | select(has("table"))] | length') == 0 ]] || exit 80

	scratch=$(mktemp -d)
	conf=/etc/surflare/mode.conf
	wd=/usr/local/sbin/surflare_watchdog.sh
	mkdir -p /usr/local/sbin /var/lock
	if [[ $scenario == systemd ]]; then
		mkdir -p /run/systemd/system /etc/systemd/system /etc/systemd/system-sleep
	else
		printf 'DISTRIB_ID=OpenWrt\n' >/etc/openwrt_release
	fi
	: >/dev/kmsg
	fail() {
		printf 'FAIL %s: %s\n' "$CASE_ID" "$*"
		exit 1
	}

	# The Bash child exits even though install.sh ignores opkg's return value.
	# A fresh marker records whether the real installer reached that boundary.
	# The installer runs this exported function in a child Bash process.
	# shellcheck disable=SC2329
	opkg() {
		printf '%s\n' "$*" >>"$INSTALL_LAB/package-call"
		[[ $* == 'update -q' ]] || exit 83
		exit 84
	}
	export INSTALL_LAB="$scratch"
	export -f opkg
	install_stage() {
		rc=0
		: >"$scratch/package-call"
		env "$@" /bin/bash /repo/install.sh >"$scratch/install.out" 2>&1 || rc=$?
		printf '%s installer_rc=%s\n' "$CASE_ID" "$rc"
		cat "$scratch/install.out"
	}
	check_payload() {
		[[ $rc == 84 && $(cat "$scratch/package-call") == 'update -q' ]] ||
			fail 'did not reach exactly one package update'
		cmp -s /repo/surflare_watchdog.sh "$wd" || fail 'wrong installed watchdog'
		cmp -s /repo/router/lib/smartdns_exit.py /usr/local/lib/surflare/smartdns_exit.py ||
			fail 'wrong installed selected-exit helper'
		[[ $(stat -c '%a' /usr/local/lib/surflare/smartdns_exit.py) == 644 ]] ||
			fail 'wrong selected-exit helper permissions'
		cmp -s /repo/router/lib/dns_transition.py /usr/local/lib/surflare/dns_transition.py ||
			fail 'wrong installed DNS transition coordinator'
		[[ $(stat -c '%a' /usr/local/lib/surflare/dns_transition.py) == 644 ]] ||
			fail 'wrong DNS transition coordinator permissions'
		cmp -s "/repo/router/$mode/surflare-lan-tproxy.nft" /etc/surflare-lan-tproxy.nft ||
			fail 'wrong installed router template'
	}
	check_dns() {
		writer_rc=0
		# Do not set SURFLARE_MODE_CONF or repair the installed file in this shell.
		selection=$(/bin/bash -c '
			. "$1" --source-only || exit
			_read_session_mode "$MODE_CONF" policy
			_ensure_dns_enforce
		' _ "$wd") || writer_rc=$?
		families=$(nft -j list tables | jq -r '[.nftables[].table? | select(.name == "dns_enforce") | .family] | sort | join(",")')
		printf '%s selection=[%s] writer_rc=%s dns_families=[%s]\n' \
			"$CASE_ID" "$selection" "$writer_rc" "$families"
		[[ $selection == "$mode $session" && $writer_rc == 0 && $families == "$expected" ]]
	}
	seed_selection() {
		mkdir -p /etc/surflare
		printf '  # Keep this site selection\n SESSION_MODE=%s\nMODE="%s"\n' \
			"$session" "$mode" >"$conf"
		chmod 600 "$conf"
		printf '# Site-specific bypass list\n' >/etc/surflare/bypass-macs.conf
	}

	case $session in
	surflare)
		expected=ip
		other=retired
		;;
	retired)
		expected=inet
		other=surflare
		;;
	*) exit 80 ;;
	esac
	case $scenario in
	systemd)
		# The installer child invokes this exported replacement.
		# shellcheck disable=SC2329
		systemctl() {
			printf '%s\n' "$*" >>"$INSTALL_LAB/systemctl-call"
			exit 85
		}
		export -f systemctl
		install_stage
		[[ $rc == 85 && $(cat "$scratch/systemctl-call") == daemon-reload ]] ||
			fail 'host installer did not reach its service installation boundary'
		cmp -s /repo/surflare_watchdog.sh "$wd" || fail 'wrong installed host watchdog'
		[[ ! -e /usr/local/lib/surflare/smartdns_exit.py &&
			! -L /usr/local/lib/surflare/smartdns_exit.py ]] ||
			fail 'router-only selected-exit helper installed on a host'
		[[ ! -e /etc/surflare-lan-tproxy.nft && ! -e $conf &&
			! -s $scratch/package-call ]] || fail 'host install used the router payload'
		;;
	fresh)
		install_stage "SURFLARE_MODE=$mode" "SURFLARE_SESSION_MODE=$session"
		check_payload
		check_dns || fail 'fresh installer output did not select the expected DNS table'
		;;
	reinstall)
		seed_selection
		cp "$conf" "$scratch/before-mode"
		identity=$(stat -c '%i:%a:%u:%g' "$conf")
		install -m 755 /repo/surflare_watchdog.sh "$wd"
		check_dns || fail 'seeded installation cannot arm DNS'
		if [[ $session == retired ]]; then
			nft add element inet dns_enforce vpn_bypass '{ 192.0.2.31 }'
			nft add element inet dns_enforce vpn_bypass6 '{ 2001:db8::31 }'
		fi
		before=$(nft -j -p list ruleset)
		for pass in from-disk matching-assertions; do
			if [[ $pass == from-disk ]]; then
				install_stage
			else
				install_stage "SURFLARE_MODE=$mode" "SURFLARE_SESSION_MODE=$session"
			fi
			check_payload
			check_dns || fail "reinstall ($pass) left the installed writer without the selected family"
			cmp -s "$scratch/before-mode" "$conf" &&
				[[ $(stat -c '%i:%a:%u:%g' "$conf") == "$identity" ]] ||
				fail "reinstall ($pass) changed mode.conf"
			[[ $(cat /etc/surflare/bypass-macs.conf) == '# Site-specific bypass list' ]] ||
				fail "reinstall ($pass) changed the site bypass file"
			after=$(nft -j -p list ruleset)
			[[ $after == "$before" ]] || fail "reinstall ($pass) changed live DNS rules"
		done
		;;
	*)
		local -a request=("SURFLARE_MODE=$mode" "SURFLARE_SESSION_MODE=$session")
		case $scenario in
		missing-mode) request=("SURFLARE_SESSION_MODE=$session") ;;
		missing-session) request=("SURFLARE_MODE=$mode") ;;
		invalid-mode) request=(SURFLARE_MODE=bogus "SURFLARE_SESSION_MODE=$session") ;;
		invalid-session) request=("SURFLARE_MODE=$mode" SURFLARE_SESSION_MODE=bogus) ;;
		missing-installed)
			printf 'previous watchdog\n' >"$wd"
			;;
		incomplete)
			seed_selection
			printf 'MODE="%s"\n' "$mode" >"$conf"
			;;
		duplicate)
			seed_selection
			printf 'SESSION_MODE="%s"\n' "$session" >>"$conf"
			;;
		unknown-field)
			seed_selection
			printf 'UNKNOWN=unused\n' >>"$conf"
			;;
		dangling)
			mkdir -p /etc/surflare
			ln -s "$scratch/missing-mode" "$conf"
			;;
		conflicting-mode)
			seed_selection
			if [[ $mode == rule ]]; then request=(SURFLARE_MODE=global); else request=(SURFLARE_MODE=rule); fi
			;;
		conflicting-session)
			seed_selection
			request=("SURFLARE_SESSION_MODE=$other")
			;;
		empty-assertion)
			seed_selection
			request=(SURFLARE_SESSION_MODE=)
			;;
		*) exit 80 ;;
		esac
		tar --sort=name -cf "$scratch/before.tar" -C / etc usr/local run var
		install_stage "${request[@]}"
		tar --sort=name -cf "$scratch/after.tar" -C / etc usr/local run var
		[[ $rc != 0 && ! -s $scratch/package-call ]] || fail 'invalid selection reached package operations'
		cmp -s "$scratch/before.tar" "$scratch/after.tar" || fail 'invalid selection changed installed files'
		[[ $(nft -j list tables | jq '[.nftables[] | select(has("table"))] | length') == 0 ]] ||
			fail 'invalid selection changed the ruleset'
		;;
	esac
	printf 'PASS %s\n' "$CASE_ID"
}

passed=0 failed=0
run_case() {
	local name="$1/$2/$3" output rc=0
	output=$(timeout 20 bwrap --die-with-parent --unshare-user --uid 0 --gid 0 \
		--unshare-net --unshare-pid --unshare-ipc --unshare-uts --cap-add CAP_NET_ADMIN \
		--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin \
		--symlink usr/lib /lib --symlink usr/lib64 /lib64 --proc /proc --dev /dev \
		--tmpfs /etc --tmpfs /var --tmpfs /run --tmpfs /tmp --tmpfs /usr/local \
		--ro-bind "$ROOT" /repo --chdir /tmp --clearenv \
		--setenv PATH /usr/bin:/usr/sbin:/bin:/sbin --setenv LC_ALL C \
		--setenv HOST_NET "$(readlink /proc/self/ns/net)" \
		--setenv HOST_PID "$(readlink /proc/self/ns/pid)" \
		--setenv HOST_MNT "$(readlink /proc/self/ns/mnt)" --setenv CASE_ID "$name" \
		-- /bin/bash -eu -o pipefail -c "$(declare -f in_lab); in_lab \"\$@\"" _ "$@" 2>&1) || rc=$?
	printf '%s\n' "$output"
	if [[ $rc == 0 && $output == *$'\n'"PASS $name" ]]; then
		passed=$((passed + 1))
	elif [[ $rc == 1 && $output == *$'\n'"FAIL $name: "* ]]; then
		failed=$((failed + 1))
	else
		printf 'ERROR: installer lab did not complete %s (rc=%s)\n' "$name" "$rc"
		exit 2
	fi
}

for mode in rule global; do
	for session in surflare retired; do
		run_case fresh "$mode" "$session"
		run_case reinstall "$mode" "$session"
	done
done
for mode in rule global; do
	for session in surflare retired; do
		for scenario in missing-mode missing-session invalid-mode invalid-session missing-installed incomplete \
			duplicate unknown-field dangling conflicting-mode conflicting-session empty-assertion; do
			run_case "$scenario" "$mode" "$session"
		done
	done
done
run_case systemd global surflare
printf 'RESULT: %s passed, %s failed\n' "$passed" "$failed"
[[ $passed == 57 && $failed == 0 ]]
