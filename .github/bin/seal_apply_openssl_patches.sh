#!/bin/bash
# seal: apply the OpenSSL CVE backports vendored in seal-openssl/ to the
# pristine OpenSSL source tree in the current directory, in file-name order,
# then fail unless every fix is present in the tree about to be compiled.
# Every leg that builds the OpenSSL the wheels statically bundle (manylinux,
# macOS, Windows) runs this between extracting the release tarball and
# Configure, so the shipped libssl/libcrypto always carry the fixes.
#
# Usage: seal_apply_openssl_patches.sh <path to seal-openssl/>
set -euxo pipefail
export LC_ALL=C

# Windows passes backslash paths, which bash would read as glob escapes.
PATCH_DIR="${1//\\//}"

# Inside a git work tree `git apply` only patches paths below the current
# directory and silently skips the rest, so the tree must stand alone.
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "$(pwd) is inside a git work tree; extract OpenSSL outside it" >&2
    exit 1
fi
test -f VERSION.dat
test -f ssl/statem/statem_clnt.c
test -f crypto/pkcs7/pk7_smime.c

count=0
for p in "$PATCH_DIR"/*.patch; do
    echo "applying $(basename "$p")"
    # A Windows checkout with core.autocrlf=true turns the patch into CRLF,
    # which no longer matches the LF OpenSSL sources; strip the CRs, and keep
    # git from rewriting the patched files with CRLF on the way out.
    tr -d '\r' < "$p" | git -c core.autocrlf=false apply --verbose -
    count=$((count + 1))
done
test "$count" -ge 1

# Fix-line gates, one per vendored patch: fail the build if a fix is absent.
# CVE-2024-12797: RPK verification failure is fatal under SSL_VERIFY_PEER.
grep -F 'v_ok = ssl_verify_rpk(sc, sc->session->peer_rpk);' ssl/statem/statem_clnt.c
grep -F 'if (v_ok <= 0 && sc->verify_mode != SSL_VERIFY_NONE) {' ssl/statem/statem_clnt.c
# CVE-2026-45447: PKCS7_verify() frees only the BIOs it pushed, never the
# caller-owned indata BIO.
grep -F 'while (p7bio != NULL && p7bio != indata) {' crypto/pkcs7/pk7_smime.c
grep -F 'next = BIO_pop(p7bio);' crypto/pkcs7/pk7_smime.c
