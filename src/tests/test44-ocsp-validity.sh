#!/bin/sh
# OCSP staple validity table, expiry policy and invalid signature handling.

. hitch_test.sh

unset SSL_CERT_DIR
unset SSL_CERT_FILE

CERTSDIR="$TESTDIR/certs"
REJECTPORT=$(expr "$LISTENPORT" + 1000)

cat >policy-soft.cfg <<EOF
backend = "[127.0.0.1]:8000"
frontend = {
	host = "127.0.0.1"
	port = "$LISTENPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
	ocsp-resp-file = "$CERTSDIR/valid.example.com.ocsp"
	ocsp-verify-staple = on
}
ocsp-expired-policy = soft
EOF

export SSL_CERT_FILE="$CERTSDIR/valid.example.com-ca-chain.pem"
run_cmd hitch --test --config=policy-soft.cfg

sed 's/ocsp-expired-policy = soft/ocsp-expired-policy = reject/' \
	policy-soft.cfg >policy-reject.cfg
run_cmd hitch --test --config=policy-reject.cfg

sed 's/ocsp-expired-policy = soft/ocsp-expired-disconnect = on/' \
	policy-soft.cfg >policy-disconnect.cfg
run_cmd hitch --test --config=policy-disconnect.cfg

cat >policy-bad.cfg <<EOF
backend = "[127.0.0.1]:8000"
frontend = {
	host = "127.0.0.1"
	port = "$LISTENPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
}
ocsp-expired-policy = "not-a-policy"
EOF
run_cmd -s 1 hitch --test --config=policy-bad.cfg

cat >no-staple.cfg <<EOF
backend = "[127.0.0.1]:8000"
frontend = {
	host = "127.0.0.1"
	port = "$LISTENPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
	ocsp-verify-staple = off
}
ocsp-expired-policy = soft
EOF
run_cmd hitch --test --config=no-staple.cfg

cp "$CERTSDIR/valid.example.com.ocsp" bad-signature.ocsp
# Flip the first byte of the RSA signature value in the fixed test fixture.
printf '\000' | dd of=bad-signature.ocsp bs=1 seek=246 count=1 \
	conv=notrunc >/dev/null 2>&1
cat >bad-signature.cfg <<EOF
backend = "[127.0.0.1]:8000"
frontend = {
	host = "127.0.0.1"
	port = "$LISTENPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
	ocsp-resp-file = "$PWD/bad-signature.ocsp"
	ocsp-verify-staple = on
}
ocsp-expired-policy = soft
EOF
run_cmd -s 1 hitch --test --config=bad-signature.cfg

unset SSL_CERT_FILE

# The shipped OCSP fixture has only thisUpdate. The refresh interval gives
# it a finite deadline, and that deadline is in 2021, so the production
# logical clock classifies it as expired in the test environment.
cat >expired-soft.cfg <<EOF
backend = "[127.0.0.1]:9"
workers = 1
log-level = 2
frontend = {
	host = "127.0.0.1"
	port = "$LISTENPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
	ocsp-resp-file = "$CERTSDIR/valid.example.com.ocsp"
	ocsp-verify-staple = off
}
ocsp-expired-policy = soft
EOF

start_hitch --config="$PWD/expired-soft.cfg"
s_client -connect "127.0.0.1:$LISTENPORT" \
	-servername valid.example.com \
	-status \
	-CAfile "$CERTSDIR/valid.example.com-ca-chain.pem" \
	>soft-client.dump 2>&1 || true

grep -q 'OCSP response: no response sent' soft-client.dump ||
	fail "soft policy sent or did not omit the expired staple"
grep -q 'Verify return code: 0 (ok)' soft-client.dump ||
	fail "soft policy disconnected the TLS handshake"
grep -q 'is expired' hitch.log ||
	fail "soft policy did not log the expired staple"
grep -q 'policy=warn-and-continue' hitch.log ||
	fail "soft policy did not record its continuation action"
stop_hitch

cat >expired-reject.cfg <<EOF
backend = "[127.0.0.1]:9"
workers = 1
log-level = 2
frontend = {
	host = "127.0.0.1"
	port = "$REJECTPORT"
}
pem-file = {
	cert = "$CERTSDIR/valid.example.com"
	ocsp-resp-file = "$CERTSDIR/valid.example.com.ocsp"
	ocsp-verify-staple = off
}
ocsp-expired-policy = reject
EOF

start_hitch --config="$PWD/expired-reject.cfg"
if s_client -connect "127.0.0.1:$REJECTPORT" \
	-servername valid.example.com \
	-status \
	-CAfile "$CERTSDIR/valid.example.com-ca-chain.pem" \
	>reject-client.dump 2>&1; then
	fail "reject policy allowed the expired-staple handshake"
fi

grep -q 'policy=reject-handshake' hitch.log ||
	fail "reject policy did not log the fatal action"
grep -Eq 'alert number 80|tlsv1 alert|Handshake failure' \
	reject-client.dump hitch.log ||
	fail "reject policy did not terminate the handshake"
stop_hitch

echo "test44 OCSP validity/policy checks passed"
