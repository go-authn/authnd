// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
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

	// Spellings that are not the RFC 9068 media type, however close: case is
	// folded and "application/" may be left out, nothing else.
	for _, typ := range []string{
		"JWT", "jwt", "application/jwt", "", "id_token+jwt", "logout+jwt", "dpop+jwt",
		" at+jwt", "at+jwt ", "at+jwt;v=1", "application/", "application/application/at+jwt",
	} {
		tok := p.tokenTyp(t, typ, map[string]any{"preferred_username": "alice@univ-a.example"})
		code, creds := bindWithToken(t, r, "", tok)
		if code == ldap.Success {
			t.Errorf("a token with typ %q, audience matching, bound", typ)
			continue
		}
		if !strings.Contains(string(creds), "invalid_token") {
			t.Errorf("typ %q: the challenge was %q", typ, creds)
		}
	}
}

func TestAnAccessTokenTypeBinds(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")

	for _, typ := range []string{"at+jwt", "application/at+jwt", "AT+JWT", "Application/At+Jwt"} {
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

// RFC 9068 2.2: an access token MUST carry iss, exp, aud, sub, client_id, iat
// and jti. Each one missing is refused by default; the opt-out keeps accepting
// a token without them.
func TestAnAccessTokenMissingARequiredClaimIsRefused(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")
	opt := oidcServer(t, p, `token_type = "`+TokenTypeAnyUnsafe+`"`+"\n", "")

	for _, claim := range []string{"iss", "exp", "aud", "sub", "client_id", "iat", "jti"} {
		claims := map[string]any{"preferred_username": "alice@univ-a.example", claim: nil}
		tok := p.tokenTyp(t, "at+jwt", claims)
		code, creds := bindWithToken(t, r, "", tok)
		if code == ldap.Success {
			t.Errorf("a token without %q bound", claim)
			continue
		}
		if !strings.Contains(string(creds), "invalid_token") {
			t.Errorf("without %q: the challenge was %q", claim, creds)
		}
		// iss, exp and aud are also the library's own requirements, so only the
		// other four tell the opt-out from the default.
		switch claim {
		case "sub", "client_id", "iat", "jti":
			if code, creds := bindWithToken(t, opt, "", tok); code != ldap.Success {
				t.Errorf("without %q the opt-out refused it: %v %q", claim, code, creds)
			}
		}
	}
}

// A required claim that is present but empty or of the wrong type is as good
// as absent.
func TestAnAccessTokenWithAnEmptyRequiredClaimIsRefused(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")

	for _, c := range []map[string]any{
		{"client_id": ""}, {"jti": ""}, {"client_id": 7}, {"jti": []string{"a"}}, {"iat": "now"},
		{"jti": " "}, {"sub": "\t"},
	} {
		c["preferred_username"] = "alice@univ-a.example"
		tok := p.tokenTyp(t, "at+jwt", c)
		if code, creds := bindWithToken(t, r, "", tok); code == ldap.Success {
			t.Errorf("claims %v bound", c)
		} else if !strings.Contains(string(creds), "invalid_token") {
			t.Errorf("claims %v: the challenge was %q", c, creds)
		}
	}
}

// JSON null is not a claim. The helper deletes a claim given as nil, so null is
// sent as raw JSON; "iat" and "exp" are the ones a NumericDate reader reads as 0.
func TestAnAccessTokenWithANullRequiredClaimIsRefused(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")

	for _, claim := range []string{"iss", "exp", "aud", "sub", "client_id", "iat", "jti"} {
		tok := p.tokenTyp(t, "at+jwt", map[string]any{
			"preferred_username": "alice@univ-a.example",
			claim:                json.RawMessage("null"),
		})
		if code, creds := bindWithToken(t, r, "", tok); code == ldap.Success {
			t.Errorf("a token with %q null bound", claim)
		} else if !strings.Contains(string(creds), "invalid_token") {
			t.Errorf("%q null: the challenge was %q", claim, creds)
		}
	}
}

// go-authn/oidc v0.12.0: a NumericDate that is null or outside years 1 to 9999
// is refused. "nbf": null used to read as 1970 and so ACCEPTED the token; the
// opt-out does not bring that back, since the check is the library's.
func TestATokenWithANullOrOutOfRangeDateIsRefused(t *testing.T) {
	p := newProvider(t)
	r := oidcServer(t, p, "", "")
	opt := oidcServer(t, p, `token_type = "`+TokenTypeAnyUnsafe+`"`+"\n", "")

	for _, c := range []map[string]any{
		{"nbf": json.RawMessage("null")},
		{"exp": json.RawMessage("1e308")},
		{"nbf": json.RawMessage("-62135596801")},
		{"iat": json.RawMessage("253402300800")},
	} {
		c["preferred_username"] = "alice@univ-a.example"
		for name, srv := range map[string]*running{"default": r, "opt-out": opt} {
			for _, typ := range []string{"at+jwt", "JWT"} {
				if name == "default" && typ == "JWT" {
					continue
				}
				tok := p.tokenTyp(t, typ, c)
				if code, creds := bindWithToken(t, srv, "", tok); code == ldap.Success {
					t.Errorf("%s, typ %s, claims %v: bound", name, typ, c)
				} else if !strings.Contains(string(creds), "invalid_token") {
					t.Errorf("%s, typ %s, claims %v: the challenge was %q", name, typ, c, creds)
				}
			}
		}
	}
}

func TestAnUnknownTokenTypeIsRefusedAtStartup(t *testing.T) {
	p := newProvider(t)
	// The opt-out is one exact string: another case, a space or a media-type
	// prefix is an unknown token_type and refused.
	for _, v := range []string{"JWT", "ANY_UNSAFE_ACCEPT_ID_TOKENS", TokenTypeAnyUnsafe + " ", "application/" + TokenTypeAnyUnsafe, "any"} {
		path := write(t, t.TempDir(), "c.hcl", `
listen  = "127.0.0.1:0"
base_dn = "dc=example,dc=org"
user "alice" { password = "hunter2" }
`+p.block(`token_type = "`+v+`"`+"\n"))
		out, err := execute(t, "check", path)
		if err == nil {
			t.Errorf("check accepted token_type %q:\n%s", v, out)
			continue
		}
		if !strings.Contains(err.Error()+out, "token_type") {
			t.Errorf("token_type %q: the refusal does not name the setting: %v\n%s", v, err, out)
		}
	}
}

// The opt-out is a downgrade, so `check` says so where the operator looks.
func TestCheckWarnsOfTheOptOut(t *testing.T) {
	p := newProvider(t)
	conf := func(extra string) string {
		return write(t, t.TempDir(), "c.hcl", `
listen  = "127.0.0.1:0"
base_dn = "dc=example,dc=org"
user "alice" { password = "hunter2" }
`+p.block(extra))
	}
	out, err := execute(t, "check", conf(`token_type = "`+TokenTypeAnyUnsafe+`"`+"\n"))
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if !strings.Contains(out, TokenTypeAnyUnsafe) {
		t.Errorf("no warning about the opt-out:\n%s", out)
	}
	out, err = execute(t, "check", conf(""))
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if strings.Contains(out, TokenTypeAnyUnsafe) {
		t.Errorf("a warning about an opt-out nobody set:\n%s", out)
	}
}
