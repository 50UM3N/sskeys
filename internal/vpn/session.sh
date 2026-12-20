#!/bin/sh
# Embedded in sskeys. The parent supplies canonical fields and two public keys.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
unset WG_QUICK_USERSPACE_IMPLEMENTATION
umask 077
quick=$1 wg=$2 tools=$3 action=$4 expected_local=$5 expected_peer=$6 platform=$7
dir=$(mktemp -d /tmp/sskeys.XXXXXXXX)
profile=$dir/sskeys.conf
started=no
iface=sskeys
index=

# A replacement interface, a second peer or a changed identity ends ownership.
matches() {
    if [ "$platform" = darwin ]; then
        [ "$(cat /var/run/wireguard/sskeys.name 2>/dev/null)" = "$iface" ] || return 1
    elif [ -n "$index" ]; then
        [ "$(cat /sys/class/net/sskeys/ifindex 2>/dev/null)" = "$index" ] || return 1
    fi
    [ "$("$wg" show "$iface" public-key 2>/dev/null)" = "$expected_local" ] &&
        [ "$("$wg" show "$iface" peers 2>/dev/null)" = "$expected_peer" ]
}

# The route monitor on macOS must never inherit the protocol's pipes.
change() {
    # A macOS route monitor must be able to terminate its own subprocess.
    if [ "$platform" = darwin ]; then
        (trap - TERM PIPE; PATH="$tools:$PATH" exec "$quick" "$1" "$profile") </dev/null >/dev/null 2>&1
    else
        PATH="$tools:$PATH" "$quick" "$1" "$profile" </dev/null >/dev/null 2>&1
    fi
}

absent() {
    interfaces=$("$wg" show interfaces 2>/dev/null) || return 1
    case " $interfaces " in
        *" $iface "*) return 1 ;;
        *) return 0 ;;
    esac
}

finish() {
    result=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [ "$started" = yes ]; then
        if matches; then
            change down || result=1
        else
            absent || result=1
        fi
    fi
    rm -f "$profile"
    rmdir "$dir"
    exit "$result"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
while :; do
    IFS= read -r line || exit 1
    [ "$line" = END ] && break
    printf '%s\n' "$line"
done >"$profile"
if [ "$action" = up ]; then
    # Let the transition finish even if the foreground group is interrupted.
    # The parent's pipe closes on cancellation, including during startup.
    trap '' HUP INT TERM
    change up
    started=yes
    trap 'exit 0' HUP TERM
fi
if [ "$platform" = darwin ]; then
    iface=$(cat /var/run/wireguard/sskeys.name)
elif [ -r /sys/class/net/sskeys/ifindex ]; then
    index=$(cat /sys/class/net/sskeys/ifindex)
fi
matches || exit 1
if [ "$action" = down ]; then
    change down
    exit
fi
trap '' PIPE
printf 'ready\n'
while IFS= read -r request; do
    [ "$request" = status ] && matches || exit 1
    "$wg" show "$iface" latest-handshakes 2>/dev/null
done
