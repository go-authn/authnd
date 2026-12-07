// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"github.com/go-authn/totp"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-authn/directory"
	"github.com/go-authn/directory/hcldir"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclparse"
)

// A config is one HCL file, or a directory of them read as one.
//
// A directory of small files is a deployment shape, not a convenience: the
// people can come from one file managed by configuration management and the
// listener from another managed by hand, and neither has to know about the
// other.
type config struct {
	// files are the .hcl files this was read from, in the order they were
	// read. They are kept because a write has to go back to the FILE that
	// declares somebody: the parsed struct says a person exists, not where
	// the sentence about them lives.
	files []string
	// sources are those files' bytes, by name, as they were parsed: a schema
	// block is decoded by go-authn/ldap's hclschema from its own text, at its
	// own place in its file (see siteschema.go).
	sources map[string][]byte

	// SchemaFiles are OpenLDAP .schema or cn=config LDIF files, loaded as
	// published ON TOP of the standard schema, in order. Schemas are the
	// schema blocks: site-local definitions in hclschema's shape. See
	// siteschema.go.
	SchemaFiles []string      `hcl:"schema_files,optional"`
	Schemas     []schemaBlock `hcl:"schema,block"`

	// Listen is where to answer. The default is loopback, because a
	// directory that appears on every interface the moment it starts is a
	// decision somebody should make on purpose.
	Listen string `hcl:"listen,optional"`
	// BaseDN is the root of what this server publishes. People are under
	// ou=people, groups under ou=groups.
	BaseDN string `hcl:"base_dn,optional"`

	// CertFile and KeyFile turn on TLS.
	CertFile string `hcl:"cert_file,optional"`
	KeyFile  string `hcl:"key_file,optional"`

	// StartTLS serves the certificate on a PLAINTEXT listener, to be
	// upgraded by a client that asks (RFC 4511 4.14), instead of on an
	// ldaps:// one where the handshake happens before any LDAP at all.
	//
	// ⛔ It is one or the other, and it has to be: a listener cannot both
	// require a handshake and wait to see whether one is asked for. This
	// used to be documented as both at once, which no deployment ever got --
	// the listener was wrapped in TLS, so the StartTLS the comment promised
	// had no plaintext connection left to upgrade.
	//
	// Which one a site wants is about its CLIENTS, not about security:
	// ldaps:// is what most of them are configured for, and StartTLS is what
	// a client pointed at 389 with "use TLS" ticked will ask for. A site
	// that needs both runs two of this server.
	StartTLS bool `hcl:"starttls,optional"`

	// PublishNTHash publishes sambaNTPassword for the people whose source
	// holds one. It is what lets a Samba or an SMB server authenticate
	// through this directory -- and it is a CREDENTIAL, so it needs TLS or a
	// listener that is not on the network.
	PublishNTHash bool `hcl:"publish_nt_hash,optional"`
	// Samba is the domain publish_nt_hash needs: see sambaBlock.
	Samba *sambaBlock `hcl:"samba,block"`

	// Kerberos, when present, makes this a KDC as well as a directory: the
	// same people, issued tickets instead of only being looked up.
	Kerberos *kerberosBlock `hcl:"kerberos,block"`

	// MFA, when present, is what a person's bind must carry beyond a password.
	MFA *mfaBlock `hcl:"mfa,block"`

	// OIDC accepts a token at the bind, over SASL OAUTHBEARER. See oidc.go
	// for why it is not the password field.
	OIDC *oidcBlock `hcl:"oidc,block"`

	Readers     []readerBlock  `hcl:"reader,block"`
	Users       []userBlock    `hcl:"user,block"`
	Groups      []groupBlock   `hcl:"group,block"`
	Directories []hcldir.Block `hcl:"users,block"`

	// Refresh is how often every source is read again, in the form Go parses
	// ("60s"). Empty means 60s; "0" means never, which is v0.13.4's reading
	// once at startup. MaxAge is how old the data being served may get while
	// refreshes keep failing before searches and binds that need it answer
	// unavailable instead (refresh.go). Empty means ten minutes (at least ten
	// refresh periods); "0" means no limit, and so does an unset one when Refresh
	// is "0".
	Refresh string `hcl:"refresh,optional"`
	MaxAge  string `hcl:"max_age,optional"`

	// MaxConnections and MaxConnectionsPerIP bound the connections held at
	// once (default 4096 and no per-address limit; 0 means no limit).
	// OperationTimeout bounds one LDAP operation (default "30s"; a bind that
	// waits on an upstream directory past it is answered unavailable, 52).
	// StartupTimeout bounds opening and first reading the sources (default
	// "60s"). See limits.go.
	MaxConnections      *int   `hcl:"max_connections,optional"`
	MaxConnectionsPerIP *int   `hcl:"max_connections_per_ip,optional"`
	OperationTimeout    string `hcl:"operation_timeout,optional"`
	StartupTimeout      string `hcl:"startup_timeout,optional"`
}

// An mfaBlock asks for more than a password at a bind.
//
// LDAP's simple bind carries one field, so the code goes on the END of the
// password -- "hunter2314159" -- which is what every appliance doing this
// does. There is nowhere else to put it: no round trip, no extra field, and a
// client that speaks LDAP will not learn one.
type mfaBlock struct {
	// Factors is how many must be satisfied. 2 is the point of the block;
	// 1 means a password alone and is refused as a configuration that says
	// something it does not mean.
	Factors int `hcl:"factors,optional"`
	// DistinctKinds requires them to be of different kinds -- what
	// "two-factor" is normally taken to mean, and what stops two things a
	// person KNOWS from counting as two.
	DistinctKinds bool `hcl:"distinct_kinds,optional"`
	// Digits is how many digits the codes have. 0 means 6.
	Digits int `hcl:"digits,optional"`
	// Period is how many seconds one code lasts. 0 means 30.
	Period int `hcl:"period,optional"`
	// Window is how many steps either side of now are accepted, for clocks
	// that differ. 0 means 1 -- and each step is a step of somebody else's
	// guessing time, so it is a number to set deliberately.
	Window int `hcl:"window,optional"`
	// Readers says whether the reader accounts must carry a code too. They
	// are service accounts with no phone, so they do not by default -- and a
	// site that gives one an authenticator can say so.
	Readers bool `hcl:"readers,optional"`
}

// A readerBlock is a service account that may SEARCH.
//
// Binding proves who you are; it does not entitle you to read everybody. A
// site's people are a list worth having, and a directory that hands it to
// anybody who can bind has published it.
type readerBlock struct {
	// DN is the bind DN, spelled as the client will write it.
	DN string `hcl:"dn,label"`
	// PasswordFrom is a secretsource reference to the password
	// ("systemd-creds:reader", "file:/etc/authnd/reader.pw"): the way to name
	// it. Password (the secret itself in this file) and PasswordFile (the
	// deprecated spelling of password_from = "file:PATH") are still read, and
	// exactly one of the three is required.
	PasswordFrom string `hcl:"password_from,optional"`
	Password     string `hcl:"password,optional"`
	PasswordFile string `hcl:"password_file,optional"`
	// TOTPSecretFrom is a secretsource reference to a one-time-code secret in
	// base32, for a service account that carries one; TOTPSecret is the secret
	// itself in this file (deprecated). Only asked for when the mfa block says
	// readers do. At most one of the two.
	TOTPSecretFrom string `hcl:"totp_secret_from,optional"`
	TOTPSecret     string `hcl:"totp_secret,optional"`
}

// secretFields counts how many of the given spellings of one secret are set.
func secretFields(v ...string) int {
	n := 0
	for _, s := range v {
		if s != "" {
			n++
		}
	}
	return n
}

// A userBlock is somebody written down here rather than in a directory: a
// service account, or a small site's whole list. It is go-authn/directory's
// hcldir.UserBlock -- the block go-fileshare reads too -- so it carries an
// `attributes = { ... }` map:
//
//	user "alice" {
//	  password_file = "/etc/authnd/alice.pw"
//	  attributes = {
//	    sn            = "Liddell"
//	    uidNumber     = "1000"
//	    gidNumber     = "1000"
//	    homeDirectory = "/home/alice"
//	  }
//	}
//
// ⛔ It was authnd's own struct with the same fields and no attributes, which
// is the drift hcldir was written to end: a uidNumber could come from a
// database and not from this file.
type userBlock = hcldir.UserBlock

// A groupBlock names people. It is published as a posixGroup when its
// attributes give a gidNumber, which RFC 2307 makes MUST, and as a
// groupOfNames otherwise: see entries.go.
type groupBlock = hcldir.GroupBlock

// A sambaBlock says which domain the people's sambaSID belongs to, which
// publish_nt_hash needs: sambaNTPassword is an attribute of Samba's
// sambaSamAccount, and sambaSamAccount has MUST ( uid $ sambaSID ).
//
//	samba {
//	  domain_sid           = "S-1-5-21-1004336348-1177238915-682003330"
//	  algorithmic_rid_base = 1000   # Samba's default; optional
//	}
//
// A person's sambaSID is their own sambaSID attribute when a source gives one,
// and otherwise domain_sid-RID with RID = 2 x uidNumber + algorithmic_rid_base:
// Samba's algorithmic mapping (smb.conf(5), "algorithmic rid base";
// algorithmic_pdb_uid_to_user_rid in source3/passdb/passdb.c, with
// RID_MULTIPLIER 2 and USER_RID_TYPE 0 from source3/include/passdb.h).
type sambaBlock struct {
	DomainSID string `hcl:"domain_sid"`
	// RIDBase is Samba's "algorithmic rid base". 0 means 1000, Samba's
	// default; anything else must be what the SMB server is configured with,
	// or the SIDs published here are not the ones it computes.
	RIDBase int `hcl:"algorithmic_rid_base,optional"`
}

// loadConfig reads the files and checks what can be checked without opening
// anything: a refusal at startup is worth ten at the first login.
func loadConfig(paths []string) (*config, error) {
	files, err := hclFiles(paths)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no configuration: give a .hcl file or a directory of them")
	}
	parser := hclparse.NewParser()
	var bodies []hcl.Body
	cfg := &config{sources: map[string][]byte{}}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		file, diags := parser.ParseHCL(src, f)
		if diags.HasErrors() {
			return nil, diags
		}
		bodies = append(bodies, file.Body)
		cfg.sources[f] = src
	}
	if diags := gohcl.DecodeBody(hcl.MergeBodies(bodies), nil, cfg); diags.HasErrors() {
		return nil, diags
	}
	cfg.files = files
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// hclFiles is the files named, with a directory read as the .hcl files in it,
// sorted so that two runs read them in the same order.
func hclFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, p)
			continue
		}
		matches, err := filepath.Glob(filepath.Join(p, "*.hcl"))
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("%s has no .hcl files in it", p)
		}
		out = append(out, matches...)
	}
	return out, nil
}

// check refuses what cannot work, before anything is opened or listened on.
func (c *config) check() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:3893"
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen: %q is not an address to listen on: %w", c.Listen, err)
	}
	if err := c.checkRefresh(); err != nil {
		return err
	}
	if err := c.checkLimits(); err != nil {
		return err
	}
	if c.BaseDN == "" {
		return fmt.Errorf("no base_dn: a directory has to say where it is (for example dc=example,dc=org)")
	}
	if !strings.Contains(c.BaseDN, "=") {
		return fmt.Errorf("base_dn %q is not a DN: it is written like dc=example,dc=org", c.BaseDN)
	}

	if (c.CertFile == "") != (c.KeyFile == "") {
		return fmt.Errorf("cert_file and key_file go together: one without the other serves nothing")
	}
	// ⛔ sambaNTPassword is a CREDENTIAL, not a password hash in the sense a
	// login form means it: whoever holds it authenticates as that person over
	// NTLMv2 without ever learning the password. Publishing it over a
	// plaintext socket puts it on the wire for anybody watching, so it takes
	// TLS -- or a listener that is not on the network at all.
	if c.StartTLS && !c.tls() {
		return fmt.Errorf("starttls needs cert_file and key_file: there is nothing to upgrade a connection WITH")
	}
	if c.PublishNTHash && !c.tls() && !loopback(c.Listen) {
		return fmt.Errorf("publish_nt_hash needs cert_file and key_file: an NT hash IS the credential, "+
			"and %s is not loopback, so it would cross a network in the clear", c.Listen)
	}
	if err := c.checkSamba(); err != nil {
		return err
	}

	seen := map[string]bool{}
	for _, r := range c.Readers {
		if !strings.Contains(r.DN, "=") {
			return fmt.Errorf("reader %q is not a DN: it is written like cn=reader,%s", r.DN, c.BaseDN)
		}
		if seen[strings.ToLower(r.DN)] {
			return fmt.Errorf("reader %q is defined twice", r.DN)
		}
		seen[strings.ToLower(r.DN)] = true
		switch {
		case secretFields(r.Password, r.PasswordFile, r.PasswordFrom) > 1:
			return fmt.Errorf("reader %q has more than one of password_from, password_file and password: say which one "+
				"(password_file is the deprecated spelling of password_from = \"file:PATH\")", r.DN)
		case secretFields(r.Password, r.PasswordFile, r.PasswordFrom) == 0:
			return fmt.Errorf("reader %q has no password: a reader that proves nothing is anonymous search "+
				"with extra steps", r.DN)
		case r.TOTPSecret != "" && r.TOTPSecretFrom != "":
			return fmt.Errorf("reader %q has both a totp_secret and a totp_secret_from: say which one", r.DN)
		}
	}

	people := map[string]bool{}
	for _, u := range c.Users {
		if people[u.Name] {
			return fmt.Errorf("user %q is defined twice", u.Name)
		}
		people[u.Name] = true
		switch {
		case (u.Password != "" && u.PasswordFile != "") || (u.Password != "" && u.PasswordFrom != "") || (u.PasswordFile != "" && u.PasswordFrom != ""):
			return fmt.Errorf("user %q has more than one of password_from, password_file and password: say which one "+
				"(password_file is the deprecated spelling of password_from = \"file:PATH\")", u.Name)
		case u.NTHash != "" && u.NTHashFrom != "":
			return fmt.Errorf("user %q has both an nt_hash and an nt_hash_from: say which one", u.Name)
		case u.TOTPSecret != "" && u.TOTPSecretFrom != "":
			return fmt.Errorf("user %q has both a totp_secret and a totp_secret_from: say which one", u.Name)
		case u.NTHashFrom != "" && (u.Password != "" || u.PasswordFile != "" || u.PasswordFrom != ""):
			return fmt.Errorf("user %q has both a password and an nt_hash_from: the hash is derived from the password, "+
				"so two of them can disagree", u.Name)
		case u.Password != "" && u.NTHash != "":
			return fmt.Errorf("user %q has both a password and an nt_hash: the hash is derived from the password, "+
				"so two of them can disagree", u.Name)
		case len(u.AuthorizedKeys) > 0 && u.AuthorizedKeysFile != "":
			return fmt.Errorf("user %q has both authorized_keys and an authorized_keys_file: say which one", u.Name)
		}
		if u.NTHash != "" {
			if _, err := directory.ParseNTHash(u.NTHash); err != nil {
				return fmt.Errorf("user %q: %w", u.Name, err)
			}
		}
		if u.TOTPSecret != "" {
			secret, err := directory.ParseTOTPSecret(u.TOTPSecret)
			if err != nil {
				return fmt.Errorf("user %q: %w", u.Name, err)
			}
			if err := secretLongEnough(secret); err != nil {
				return fmt.Errorf("user %q: %w", u.Name, err)
			}
		}
	}

	groups := map[string]bool{}
	for _, g := range c.Groups {
		if groups[g.Name] {
			return fmt.Errorf("group %q is defined twice", g.Name)
		}
		groups[g.Name] = true
		if len(g.Members) == 0 {
			// A group with nobody in it grants nothing, and a configuration
			// that grants nothing to nobody reads exactly like one that works.
			return fmt.Errorf("group %q has no members", g.Name)
		}
	}

	if m := c.MFA; m != nil {
		switch {
		case m.Factors == 1:
			return fmt.Errorf("mfa { factors = 1 } is a password and nothing else: remove the block, or ask for 2")
		case m.Factors < 0:
			return fmt.Errorf("mfa { factors = %d } accepts anyone", m.Factors)
		case m.Factors > 2:
			// There are two things an LDAP bind can carry, and no third.
			return fmt.Errorf("mfa { factors = %d }: a bind carries a password and a code, which is 2", m.Factors)
		case m.Digits != 0 && (m.Digits < 6 || m.Digits > 10):
			return fmt.Errorf("mfa { digits = %d }: RFC 4226 allows 6 to 10", m.Digits)
		case m.Period < 0 || m.Window < 0:
			return fmt.Errorf("mfa: a period of %d seconds and a window of %d steps", m.Period, m.Window)
		}
	}

	for _, b := range c.Directories {
		if err := b.Check(); err != nil {
			return err
		}
	}
	if len(c.Users) == 0 && len(c.Directories) == 0 {
		return fmt.Errorf("there is nobody here: name a user, or a users block reading a database or a directory")
	}
	return c.checkKerberos()
}

// tls reports whether this server can be spoken to over TLS.
func (c *config) tls() bool { return c.CertFile != "" && c.KeyFile != "" }

// loopback reports whether an address is one nothing else on the network can
// reach -- the one case where a credential may cross a socket in the clear,
// because it never leaves the machine.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// listenTCP is net.Listen, replaceable so a test can force a bound address.
var listenTCP = net.Listen

// loopbackAddr reports whether a bound address is a loopback IP: unmapped, no
// zone, as go-authn/harden redirect.Loopback requires.
func loopbackAddr(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	if !ok || ta.Zone != "" {
		return false
	}
	// A malformed IP gives the zero Addr, which is not loopback.
	ip, _ := netip.AddrFromSlice(ta.IP)
	return ip.Unmap().IsLoopback()
}

// A kerberosBlock turns this server into a KDC for one realm.
//
// ⛔ Not every directory can back one, and the difference is structural rather
// than a matter of configuration. A KDC must DECRYPT the client's
// pre-authentication with that person's long-term key, so it needs the
// PASSWORD. A source that only verifies one -- a bind against somebody else's
// LDAP -- answers "is this the right password" and cannot produce a key.
//
// check() says so at startup. The alternative is a realm that starts, accepts
// a kinit, and answers "password incorrect" to a correct password forever.
type kerberosBlock struct {
	// Realm is the realm name, conventionally the DNS domain in capitals.
	Realm string `hcl:"realm,optional"`

	// Listen is where the KDC answers, on UDP and TCP both. The default is
	// loopback on 88, the port every client tries; 88 is privileged, so a
	// server that does not run as root will want a high port and a krb5.conf
	// that names it.
	Listen string `hcl:"listen,optional"`

	// Keytab holds the key for krbtgt/REALM, which a KDC signs its own
	// tickets with, and one key per service it issues tickets to. It is the
	// same file those services read.
	Keytab string `hcl:"keytab,optional"`

	// Lifetime caps a ticket, in the form Go parses ("10h"). Empty means ten
	// hours, which is MIT's default.
	Lifetime string `hcl:"lifetime,optional"`
}

// checkKerberos validates the realm block and says what it cannot do.
func (c *config) checkKerberos() error {
	k := c.Kerberos
	if k == nil {
		return nil
	}
	if c.MFA != nil {
		// ⛔ Fail closed. A kinit proves the password and nothing else: RFC
		// 4120's PA-ENC-TIMESTAMP is encrypted under a key derived from it,
		// and carrying a second factor needs OTP pre-authentication (RFC 6560)
		// inside FAST (RFC 6113), which this KDC does not implement. A realm
		// here would issue tickets on one factor to the people the mfa block
		// says need two, and a ticket opens everything a bind does.
		return fmt.Errorf("kerberos and mfa together: the mfa block asks every bind for a password AND a code, " +
			"and a kinit carries only the password -- this KDC has no second-factor pre-authentication, " +
			"so a realm here would accept one factor where the mfa block demands two. Remove one of the blocks")
	}
	if k.Realm == "" {
		return fmt.Errorf("kerberos: no realm: a realm has to be named (for example EXAMPLE.ORG)")
	}
	if k.Realm != strings.ToUpper(k.Realm) {
		// Not a rule of the protocol, and universally assumed anyway: a
		// lower-case realm works here and confuses every client that
		// canonicalises the name it was given.
		return fmt.Errorf("kerberos: realm %q is not upper case: clients uppercase the realm they derive "+
			"from a domain, and would then ask for a realm this server does not answer for", k.Realm)
	}
	if k.Keytab == "" {
		return fmt.Errorf("kerberos: no keytab: a KDC signs its own tickets with krbtgt/%s, "+
			"and that key lives in a keytab", k.Realm)
	}
	if k.Listen == "" {
		k.Listen = "127.0.0.1:88"
	}
	if _, _, err := net.SplitHostPort(k.Listen); err != nil {
		return fmt.Errorf("kerberos listen: %q is not an address to listen on: %w", k.Listen, err)
	}
	if k.Lifetime != "" {
		if _, err := time.ParseDuration(k.Lifetime); err != nil {
			return fmt.Errorf("kerberos lifetime %q: %w", k.Lifetime, err)
		}
	}
	return nil
}

// lifetime resolves the configured ticket lifetime.
func (k *kerberosBlock) lifetime() time.Duration {
	d, err := time.ParseDuration(k.Lifetime)
	if err != nil {
		return 0 // kdc.Config resolves zero to ten hours.
	}
	return d
}

// secretLongEnough refuses a one-time-code secret go-authn/totp would
// refuse at every login (RFC 4226 R6: at least 128 bits): said at start,
// with the person's name, rather than as a failed login nobody can explain.
func secretLongEnough(secret []byte) error {
	if len(secret) < totp.MinSecret {
		return fmt.Errorf("totp_secret is %d bits, and RFC 4226 requires at least %d: enrol again with a longer secret", 8*len(secret), 8*totp.MinSecret)
	}
	return nil
}
