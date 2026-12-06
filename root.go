// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/go-authn/directory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// options is what the flags say.
type options struct {
	files []string
}

func (o *options) bind(f *pflag.FlagSet) {
	f.StringArrayVarP(&o.files, "config", "c", nil,
		"an HCL file, or a directory of .hcl files (repeatable)")
}

const longHelp = `authnd is an LDAP server for people who are somewhere else: a SQL database, a
configuration file, or another directory.

    authnd --config /etc/authnd.d
    authnd check /etc/authnd.d

It binds and searches over go-authn/directory's sources, so that what a
database holds can be read by anything that knows how to ask a directory.

What it refuses is the design:

  - the UNAUTHENTICATED BIND, which a real directory answers with success and
    which means "I am anonymous" rather than "I proved this name";
  - ANONYMOUS SEARCH, because a directory that answers everybody has published
    its people to everybody;
  - a CREDENTIAL over a plaintext socket: sambaNTPassword is not a password
    hash in the sense a login form means, and publishing it takes TLS or a
    listener that is not on the network.`

func newRootCmd() *cobra.Command {
	o := &options{}
	cmd := &cobra.Command{
		Use:           "authnd [flags]",
		Short:         "an LDAP server for people who are somewhere else",
		Long:          longHelp,
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.ArbitraryArgs,
		RunE:          func(cmd *cobra.Command, args []string) error { return serve(cmd, o, args) },
	}
	o.bind(cmd.Flags())
	cmd.AddCommand(newCheckCmd(o))
	return cmd
}

func newCheckCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check [file or directory...]",
		Short: "read the configuration, open every source, and say what would be served",
		Long: `check opens every source -- the database, the directory, the files -- and
prints what this configuration would publish and to whom, WITHOUT listening.

It is what to run before restarting something people are logging in through.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := configOf(o, args)
			if err != nil {
				return err
			}
			return report(cmd, cfg)
		},
	}
	o.bind(cmd.Flags())
	return cmd
}

func configOf(o *options, args []string) (*config, error) {
	paths := append([]string{}, o.files...)
	paths = append(paths, args...)
	if len(paths) == 0 {
		return nil, fmt.Errorf("no configuration: give a .hcl file or a directory of them")
	}
	return loadConfig(paths)
}

func serve(cmd *cobra.Command, o *options, args []string) error {
	cfg, err := configOf(o, args)
	if err != nil {
		return err
	}
	srv, err := open(cfg, cmd.OutOrStdout())
	if err != nil {
		return err
	}
	defer srv.Close()
	if err := srv.listen(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer survive(syscall.SIGHUP, cmd.OutOrStdout(), srv.reloadCert)()
	return runUntil(ctx, cmd.OutOrStdout(), srv)
}

// survive catches sig and says so, rather than let it end the process.
//
// ⛔ SIGHUP used to KILL authnd -- Go's default for a signal nobody handles --
// and systemd counts death by SIGHUP as a clean exit, so Restart=on-failure
// did not start it again: one `kill -HUP` or one logrotate postrotate took a
// directory down for good. authnd reads its configuration, certificate and
// keytab once, so there is nothing to reload; it says that, and stays up.
// The returned function stops catching.
//
// Since v0.15.0 the signal also asks for the TLS certificate to be read again
// (the hooks); the configuration and the keytab are still read at startup only.
func survive(sig os.Signal, out io.Writer, hooks ...func()) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sig)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				fmt.Fprintf(out, "%v: authnd does not reload its configuration or keytab; restart it to apply those (the TLS certificate is read again)\n", sig)
				for _, h := range hooks {
					h()
				}
			case <-done:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}

// runUntil serves until the server stops of its own accord or ctx ends.
//
// ⛔ It is separate from serve so that it can be TESTED. The shutdown path is
// the one that runs during every restart -- the one where a server that does
// not actually stop leaves a port held and the next start failing with
// "address already in use" -- and it was unreachable by any test, because
// reaching it meant sending this process a SIGTERM and ending the run it is
// part of. The signal is not the interesting part; what the loop does when
// the context ends is.
func runUntil(ctx context.Context, out io.Writer, srv *server) error {
	done := make(chan error, 1)
	go func() { done <- srv.serve() }()
	select {
	case err := <-done:
		// The server stopped on its own: a listener that died, a port taken.
		// Its error is the answer, and there is nothing to announce.
		return err
	case <-ctx.Done():
		fmt.Fprintln(out, "\nstopping")
		srv.Close()
		// ⛔ The result of serve() is still waited for and returned. A
		// shutdown that returned before the server had finished would report
		// success while connections were still being answered, which is
		// exactly the restart that does not take.
		return <-done
	}
}

// report is `check`: everything this configuration would publish, and the
// awkward half said out loud.
func report(cmd *cobra.Command, cfg *config) error {
	out := cmd.OutOrStdout()
	srv, err := open(cfg, out)
	if err != nil {
		return err
	}
	defer srv.Close()

	// ⛔ Everything the server opens before it listens, check opens too. It
	// did not: a certificate that does not load and a keytab without
	// krbtgt/REALM both passed with "this configuration can be served", and
	// the restart that followed exited 1. What check cannot know without
	// listening -- whether a port is free -- is the only thing left out.
	if cfg.tls() {
		if _, err := srv.loadCert(); err != nil {
			return err
		}
	}
	if _, err := srv.openRealm(); err != nil {
		return err
	}

	fmt.Fprintf(out, "%s://%s, base %s\n", srv.scheme(), cfg.Listen, cfg.BaseDN)
	for _, l := range cfg.limitLines() {
		fmt.Fprintln(out, l)
	}
	fmt.Fprintln(out)
	// What the site added to the schema and what each source declares, before
	// the tables whose PUBLISHED AS column shows the declared classes.
	if lines := srv.schemaLines(); len(lines) > 0 {
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
		fmt.Fprintln(out)
	}

	// What each entry is published as comes from the entries themselves,
	// built and validated exactly as a search builds them: a description of
	// them written separately would be a second answer that can disagree.
	pub := srv.publish()
	people, groupOf := map[string]*entry{}, map[string]*entry{}
	for _, e := range pub.all {
		if e.group {
			groupOf[e.name] = e
		} else {
			people[e.name] = e
		}
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "USER\tFROM\tCAN PROVE\tPUBLISHED AS\tWITH")
	for _, id := range srv.sorted() {
		e := people[id.Name()]
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", id.Name(), id.Where(), proves(id), shapeOf(e), published(e))
	}
	if err := w.Flush(); err != nil {
		return err
	}

	strangers := map[string][]string{}
	if groups := srv.groupNames(); len(groups) > 0 {
		fmt.Fprintln(out)
		w = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "GROUP\tMEMBERS\tPUBLISHED AS")
		for _, g := range groups {
			facts := srv.snap.Load().groups.by[g]
			if facts.missing != nil {
				fmt.Fprintf(w, "%s\t%v\t-\n", g, facts.missing)
				continue
			}
			members := facts.members
			shape := "NOT PUBLISHED: its attributes cannot be read"
			if e := groupOf[g]; e != nil {
				shape = shapeOf(e)
			}
			who := list(members)
			if len(members) == 0 {
				who = "nobody"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", g, who, shape)
			for _, m := range members {
				if _, known := srv.who()[m]; !known {
					strangers[g] = append(strangers[g], m)
				}
			}
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	schemaReport(out, pub)
	kerberosReport(out, cfg, srv.sorted())

	// A group naming somebody no source here has an entry for. Published as
	// it stands -- memberUid is a string, and a proxy in front of one system
	// legitimately carries names another one owns -- but said out loud,
	// because the other reading is a typo that silently grants nothing.
	for _, g := range slices.Sorted(maps.Keys(strangers)) {
		fmt.Fprintf(out, "%s names %s, who %s here: the group is published as it stands, "+
			"and nothing here can prove them\n",
			g, list(strangers[g]), plural(len(strangers[g]), "has no entry", "have no entries"))
	}

	// What a bind must carry, and who cannot satisfy it. A policy of two
	// factors and a person with one is a person who cannot log in, and that
	// is worth knowing before the restart rather than after it.
	fmt.Fprintf(out, "\na bind carries %s\n", describePolicy(srv.policy, srv.mfaDigits()))
	if srv.oidc != nil {
		// overWhat is not used here: it says "on a loopback listener" when
		// there is no certificate, which would be a claim about THIS
		// listener that nothing checked. What protects a token is said by
		// the allow_plaintext line below, or by the refusal at bind time.
		where := ""
		if cfg.tls() {
			where = overWhat(cfg)
		}
		fmt.Fprintf(out, "or a token from %s, over SASL %s%s\n",
			srv.oidc.cfg.Issuer, oauthBearer, where)
		if srv.policy.Count >= 2 {
			// ⛔ Said here because it is the one thing about this that
			// surprises people: a token is not automatically enough. What
			// the issuer put in "amr" is the only evidence there is, and a
			// provider that sends none has said it did one thing.
			fmt.Fprint(out, "  a token counts for the factors its amr claim names, "+
				"so one with no amr is refused by this policy\n")
		}
		if srv.oidc.cfg.AllowPlaintext {
			fmt.Fprint(out, "  allow_plaintext is set: a token may cross this socket in the clear, "+
				"and whoever reads it IS that person until it expires\n")
		}
		if !srv.oidc.strict {
			fmt.Fprintf(out, "  token_type = %q: a JWT with typ absent, JWT or at+jwt binds, an ID token issued for "+
				"this audience included, and the RFC 9068 2.2 claims are not required\n", TokenTypeAnyUnsafe)
		}
	}
	// Who cannot bind with a password at all. A simple bind is checked against
	// the password or a password check; an NT hash is neither -- it is what an
	// SMB server needs, published for one with publish_nt_hash -- so a person
	// known only by one is listed above and refused at every bind.
	var hashOnly []string
	for _, id := range srv.sorted() {
		if !id.Can(directory.Verifier) {
			hashOnly = append(hashOnly, id.Name())
		}
	}
	if len(hashOnly) > 0 {
		fmt.Fprintf(out, "%s cannot bind with a password: %s only what an SMB server needs (an NT hash), "+
			"which a bind cannot be checked against\n",
			list(hashOnly), plural(len(hashOnly), "the source holds", "their sources hold"))
	}
	if srv.wantsCode() {
		var without []string
		for _, id := range srv.sorted() {
			if !id.Can(directory.TOTPSecret) {
				without = append(without, id.Name())
			}
		}
		if len(without) > 0 {
			// With an oidc block they are not locked out: a token whose amr
			// names two kinds of factor satisfies the policy (observed). The
			// sentence used to say "cannot bind", which was true only of the
			// password field.
			if srv.oidc != nil {
				fmt.Fprintf(out, "%s %s no second factor here, so a password cannot satisfy this policy; "+
					"a token whose amr names two kinds still can\n",
					list(without), plural(len(without), "has", "have"))
			} else {
				fmt.Fprintf(out, "%s %s no second factor here, and cannot bind while one is required\n",
					list(without), plural(len(without), "has", "have"))
			}
		}
	}

	if len(srv.readers) == 0 {
		fmt.Fprintln(out, "no reader is declared: nothing may search, and binds are not affected")
	} else {
		var names []string
		for _, r := range cfg.Readers {
			names = append(names, r.DN)
		}
		fmt.Fprintf(out, "%s may search; every other bound client may not\n", list(names))
	}
	// ⛔ The sentence a site needs BEFORE it points a file server here.
	if cfg.PublishNTHash {
		fmt.Fprintf(out, "sambaNTPassword is published%s: it IS the credential, "+
			"and whoever reads it authenticates as that person over NTLMv2\n", overWhat(cfg))
		fmt.Fprintf(out, "  in sambaSamAccount, with sambaSIDs in %s (a person's own sambaSID, or RID 2 x uidNumber + %d)\n",
			cfg.Samba.DomainSID, cfg.Samba.ridBase())
	} else {
		fmt.Fprintln(out, "sambaNTPassword is not published, so nothing here can authenticate an SMB session "+
			"(NTLMv2 needs the password or its MD4, and a bind cannot answer it)")
	}
	fmt.Fprintln(out, "\nthis configuration can be served")
	return nil
}

// proves is what a source could give for somebody: never what it IS.
func proves(id *directory.Identity) string {
	var have []string
	switch {
	case id.Can(directory.Password):
		have = append(have, "a password")
	case id.Can(directory.Verifier):
		have = append(have, "a password check")
	}
	if id.Can(directory.NTHash) && !id.Can(directory.Password) {
		have = append(have, "an NT hash")
	}
	if n := len(id.Keys()); n > 0 {
		have = append(have, fmt.Sprintf("%d %s", n, plural(n, "key", "keys")))
	}
	if id.Can(directory.TOTPSecret) {
		have = append(have, "a one-time-code secret")
	}
	if len(have) == 0 {
		return "nothing"
	}
	return list(have)
}

// published is the attributes this person's entry carries, read off the entry
// a search would return: every attribute but objectClass.
func published(e *entry) string {
	if e == nil {
		return "-"
	}
	var attrs []string
	for _, a := range e.Attributes {
		if !strings.EqualFold(a.Name, "objectClass") {
			attrs = append(attrs, a.Name)
		}
	}
	return list(attrs)
}

// schemaReport says what the schema decided: who is published without
// posixAccount and why, which groups are not posixGroups, whose NT hash has no
// sambaSID to go with it, and every entry that is not published at all, with
// each problem schema.Validate named.
func schemaReport(out io.Writer, pub publication) {
	var lines []string
	for _, e := range pub.all {
		switch {
		case e.invalid != nil && !e.group && len(e.missingPosix) > 0:
			lines = append(lines, fmt.Sprintf("%s has %s: not a posixAccount, and as %s the entry fails the schema (below)",
				e.name, describeMissing(e.missingPosix), strings.Join(e.shape, ", ")))
			continue
		case e.invalid != nil:
			continue
		case !e.group && len(e.missingPosix) > 0:
			lines = append(lines, fmt.Sprintf("%s has %s: not a posixAccount, published as %s",
				e.name, describeMissing(e.missingPosix), strings.Join(e.shape, ", ")))
		case e.group && e.shape[0] == "groupOfNames":
			lines = append(lines, fmt.Sprintf("group %s has no gidNumber: not a posixGroup, published as a groupOfNames (member DNs, no memberUid)", e.name))
		case e.group && e.shape[0] == "organizationalRole":
			lines = append(lines, fmt.Sprintf("group %s has no gidNumber and nobody in it: not a posixGroup, published as an organizationalRole "+
				"(a groupOfNames needs a member)", e.name))
		}
		if e.noSID != "" {
			lines = append(lines, fmt.Sprintf("%s is published without sambaNTPassword: %s", e.name, e.noSID))
		}
		what := e.name
		if e.group {
			what = "group " + e.name
		}
		lines = append(lines, leftOffLines(e, what)...)
		for _, d := range e.dropped {
			lines = append(lines, fmt.Sprintf("%s is published without %s: %s", what, d.name, d.why))
		}
	}
	if rejected := pub.rejected(); len(rejected) > 0 {
		for _, e := range rejected {
			what := e.name
			if e.group {
				what = "group " + e.name
			}
			lines = append(lines, fmt.Sprintf("%s is NOT published: as %s it fails the schema:", what, strings.Join(e.shape, ", ")))
			for _, p := range problems(e.invalid) {
				lines = append(lines, "  - "+p)
			}
		}
	}
	if len(lines) == 0 {
		return
	}
	fmt.Fprintln(out)
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
}

// overWhat says what protects the wire, since that is the whole condition
// under which publishing a credential is defensible.
func overWhat(cfg *config) string {
	switch {
	case cfg.tls() && cfg.StartTLS:
		// The listener refuses everything until it is upgraded, so this is a
		// guarantee and not an offer: go-authn/ldap's Server.RequireTLS
		// refuses every operation until StartTLS has been asked for.
		return " over TLS, once StartTLS has been asked for"
	case cfg.tls():
		return " over TLS"
	}
	return " on a loopback listener"
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "(devel)"
}
