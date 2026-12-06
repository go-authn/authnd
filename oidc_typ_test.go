// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"strings"
	"testing"

	"github.com/go-authn/ldap"
)

// RFC 9068 4: a resource server MUST check the "typ" header, or an ID token
// issued for this client (audience = the client id) is taken for an access
// token and binds as the person it names.
func TestATokenOfTypeJWTIsRefusedByDefault(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")

	for _, typ := range []string{"JWT", "", "id_token+jwt"} {
		tok := p.tokenTyp(t, typ, map[string]any{"preferred_username": "alice@univ-a.example"})
		code, creds := bindWithToken(t, r, "", tok)
		if code == ldap.Success {
			t.Fatalf("a token with typ %q, audience matching, bound", typ)
		}
		if !strings.Contains(string(creds), "invalid_token") {
			t.Errorf("typ %q: the challenge was %q", typ, creds)
		}
	}
}

func TestAnAccessTokenTypeBinds(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")

	for _, typ := range []string{"at+jwt", "application/at+jwt", "AT+JWT"} {
		tok := p.tokenTyp(t, typ, map[string]any{"preferred_username": "alice@univ-a.example"})
		if code, creds := bindWithToken(t, r, "", tok); code != ldap.Success {
			t.Errorf("typ %q was refused: %v %q", typ, code, creds)
		}
	}
}

func TestTheExplicitOptOutAcceptsJWT(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, `token_type = "`+TokenTypeAnyUnsafe+`"`+"\n", "")

	for _, typ := range []string{"JWT", "", "at+jwt"} {
		tok := p.tokenTyp(t, typ, map[string]any{"preferred_username": "alice@univ-a.example"})
		if code, creds := bindWithToken(t, r, "", tok); code != ldap.Success {
			t.Errorf("typ %q was refused under the opt-out: %v %q", typ, code, creds)
		}
	}
}

func TestAnUnknownTokenTypeIsRefusedAtStartup(t *testing.T) {
	p := newProvider(t)
	path := write(t, t.TempDir(), "c.hcl", `
listen  = "127.0.0.1:0"
base_dn = "dc=example,dc=org"
user "alice" { password = "hunter2" }
`+p.block(`token_type = "JWT"`+"\n"))
	out, err := execute(t, "check", path)
	if err == nil {
		t.Fatalf("check accepted token_type JWT:\n%s", out)
	}
	if !strings.Contains(err.Error()+out, "token_type") {
		t.Errorf("the refusal does not name the setting: %v\n%s", err, out)
	}
}
