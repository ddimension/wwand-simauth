#!/bin/sh
# wwand-simauth host tests: the plugin script against a stand-in card.

TESTDIR="$(cd "$(dirname "$0")" && pwd)"

if [ -x "$HOME/.local/bin/ucode" ]; then
	UCODE="$HOME/.local/bin/ucode"
	export LD_LIBRARY_PATH="$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else
	UCODE=ucode
fi

rc=0
for t in "$TESTDIR"/test_*.uc; do
	out=$(cd "$TESTDIR" && "$UCODE" "$t" 2>&1) || true
	printf '%s\n' "$out"
	printf '%s\n' "$out" | grep -qE '^test_[a-z_]+: [0-9]+ checks, 0 failures$' || rc=1
done

exit $rc
