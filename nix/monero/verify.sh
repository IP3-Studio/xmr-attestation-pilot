#!/usr/bin/env bash
# Signature check for the official Monero archives (design D13, review-security L3).
#
# Usage: verify.sh HASHES_TXT KEY_ASC FINGERPRINT EXPECTED OUT_SIGNED
#   HASHES_TXT  binaryFate's clearsigned hashes.txt
#   KEY_ASC     binaryFate's public key
#   FINGERPRINT the pinned primary-key fingerprint (40 hex digits)
#   EXPECTED    lines "<sha256>  <archive>": every sha256 fetchurl uses
#   OUT_SIGNED  where to write the verified signed text
#
# Passes only if:
#   1. hashes.txt is one clearsigned message and nothing else;
#   2. `gpg --verify` reports exactly one good signature, made by a key whose
#      primary fingerprint is FINGERPRINT (the last VALIDSIG field), and no bad,
#      expired or revoked one;
#   3. every EXPECTED line is, byte for byte, a line of the text gpg verified.
# GNUPGHOME must be an empty, private directory.
set -euo pipefail

hashes=$1 key=$2 fpr=$3 expected=$4 out=$5
fail() { echo "monero signature check: FAIL: $*" >&2; exit 1; }

[[ $fpr =~ ^[0-9A-F]{40}$ ]] || fail "pinned fingerprint is not 40 upper-case hex digits"
[[ -n ${GNUPGHOME:-} && -d $GNUPGHOME ]] || fail "GNUPGHOME is not set to a directory"

# 1. One clearsigned block, no text around it.
[[ $(head -n1 "$hashes") == "-----BEGIN PGP SIGNED MESSAGE-----" ]] || fail "hashes.txt does not start with the clearsign header"
[[ $(tail -n1 "$hashes") == "-----END PGP SIGNATURE-----" ]] || fail "hashes.txt does not end with the signature"
[[ $(grep -c -- "-----BEGIN PGP" "$hashes") == 2 ]] || fail "hashes.txt holds more than one armored block"

# 2. Import only the pinned key and verify.
gpg --batch --quiet --import "$key" 2>/dev/null || true
gpg --batch --with-colons --fingerprint "$fpr" | grep -qx "fpr:::::::::$fpr:" \
  || fail "key file does not hold the pinned primary key $fpr"

status=$GNUPGHOME/verify.status
gpg --batch --status-fd 3 --verify "$hashes" 3>"$status" 2>/dev/null \
  || { cat "$status" >&2; fail "gpg --verify failed"; }
cat "$status"
[[ $(grep -c '^\[GNUPG:\] NEWSIG' "$status") == 1 ]] || fail "expected exactly one signature"
grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG)' "$status" && fail "bad, expired or revoked signature"
awk -v f="$fpr" '$1=="[GNUPG:]" && $2=="VALIDSIG" && $12==f {ok=1} END {exit !ok}' "$status" \
  || fail "no VALIDSIG whose primary key fingerprint is $fpr"

# The text gpg actually verified (dash-escaping undone by gpg itself).
rm -f "$out"
gpg --batch --status-fd 3 --output "$out" --decrypt "$hashes" 3>"$status" 2>/dev/null \
  || fail "gpg --decrypt of the clearsigned text failed"
awk -v f="$fpr" '$1=="[GNUPG:]" && $2=="VALIDSIG" && $12==f {ok=1} END {exit !ok}' "$status" \
  || fail "decrypt: no VALIDSIG for $fpr"

# 3. Every sha256 fetchurl uses is a signed line.
n=0
while IFS= read -r line; do
  [[ -z $line ]] && continue
  grep -Fxq -- "$line" "$out" || fail "not in the signed hashes.txt: $line"
  echo "signed: $line"
  n=$((n + 1))
done <"$expected"
[[ $n -gt 0 ]] || fail "no expected lines"
echo "monero signature check: PASS ($n archives, key $fpr)"
