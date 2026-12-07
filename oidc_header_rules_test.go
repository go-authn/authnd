// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/ldap"
)

// signedWithHeader signs a token whose JOSE header is raw text, so that it can
// hold what a Go map cannot (a duplicate name), with the provider's real key.
// The signature is valid, so a refusal is the header's.
func signedWithHeader(t *testing.T, p *provider, header string) string {
	t.Helper()
	now := time.Now()
	c, err := json.Marshal(map[string]any{
		"iss": p.srv.URL, "aud": "ldap", "sub": "0000-0000", "client_id": "ldap-client",
		"jti": "jti-0000", "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"preferred_username": "alice@univ-a.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	signing := b64([]byte(header)) + "." + b64(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + b64(sig)
}

// go-authn/oidc v0.12.0 and v0.13.x: a header that repeats a member name, spells
// a registered one in another case, or carries `crit` is refused under either
// token_type, whatever the signature says.
func TestAHeaderThatBreaksTheNameRulesIsRefused(t *testing.T) {
	p := newProvider(t)
	servers := map[string]*running{
		"default": oidcServer(t, p, "", ""),
		"opt-out": oidcServer(t, p, `token_type = "`+TokenTypeAnyUnsafe+`"`+"\n", ""),
	}
	for name, srv := range servers {
		// Control: the raw signer makes a token that binds.
		tok := signedWithHeader(t, p, `{"alg":"RS256","kid":"test-key-1","typ":"at+jwt"}`)
		if code, creds := bindWithToken(t, srv, "", tok); code != ldap.Success {
			t.Fatalf("%s: the control token was refused: %v %q", name, code, creds)
		}
		for _, h := range []string{
			`{"alg":"RS256","kid":"test-key-1","typ":"JWT","typ":"at+jwt"}`,
			`{"alg":"RS256","kid":"test-key-1","typ":"JWT","TYP":"at+jwt"}`,
			`{"alg":"RS256","kid":"test-key-1","Typ":"at+jwt"}`,
			`{"alg":"RS256","Kid":"test-key-1","typ":"at+jwt"}`,
			`{"alg":"RS256","kid":"test-key-1","typ":"at+jwt","kid":"test-key-1"}`,
			`{"ALG":"none","alg":"RS256","kid":"test-key-1","typ":"at+jwt"}`,
			"{\"alg\":\"RS256\",\"kid\":\"test-key-1\",\"typ\":\"JWT\",\"t\\u0079p\":\"at+jwt\"}",
			`{"alg":"RS256","kid":"test-key-1","typ":"at+jwt"} {}`,
			`{"alg":"RS256","kid":"test-key-1","typ":"at+jwt","crit":["exp"],"exp":1}`,
		} {
			code, creds := bindWithToken(t, srv, "", signedWithHeader(t, p, h))
			if code == ldap.Success {
				t.Errorf("%s: header %s BOUND", name, h)
			} else if !strings.Contains(string(creds), "invalid_token") {
				t.Errorf("%s: header %s: the challenge was %q", name, h, creds)
			}
		}
	}
}
