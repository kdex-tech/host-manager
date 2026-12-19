// Package mail answers what an SMTP server needs to know before it accepts a
// message: which domains this deployment is authoritative for, whether an
// address exists, and which account is behind it.
//
// # Why this lives in host-manager
//
// A mail server traditionally keeps its own copy of this — mox keeps a
// domains.conf listing domains, addresses and accounts. On this platform that
// file is not configuration but tenancy, and tenancy is host-manager's: the
// subjects it authenticates are identified by email address, and a second copy
// of the user list beside the mail server is a copy that goes stale. The
// failure when it does is silent — mail filed to the wrong place, or refused
// for a mailbox that exists.
//
// So the split here is deliberate, and it is the whole design:
//
//   - **Configuration** — which domains we host, their DKIM signing keys,
//     their catchall and address-separator rules, and the role addresses that
//     belong to nobody (abuse@, dmarc-reports@) — comes from an operator-authored
//     Secret, the same way every other backend in this repo is configured.
//   - **Identity** — whether pierre@example.com exists, and what account is
//     behind it — is NOT in that Secret. It is resolved against the subject
//     store host-manager already has. An address is ours when we host its
//     domain and host-manager knows a subject with that email.
//
// A Directory here holds only the configuration half. The identity half is a
// Resolver the caller supplies, because only the host has one.
package mail

import (
	"errors"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// SecretType is the kdex.dev/secret-type annotation value of the Secret this
// package loads. Its `directory` key holds the document below; DKIM private
// keys are separate keys in the same Secret, named by privateKeyRef, so the PEM
// never has to be embedded in a YAML string.
const SecretType = "mail-directory"

// DirectoryKey is the Secret data key holding the document.
const DirectoryKey = "directory"

// maxSeparators bounds the catchall separator list. mox applies every
// separator to every localpart on every RCPT TO, so an unbounded list is a
// per-recipient cost paid on the hot path.
const maxSeparators = 8

// Directory is the configuration half of the mail directory: the domains this
// deployment hosts mail for, and the addresses within them that are not
// people.
//
// Field names are the wire names the SMTP server's client reads, so an
// operator writes the same spelling the endpoint answers with and the two
// cannot drift.
type Directory struct {
	Domains  map[string]*Domain  `json:"domains"`
	Accounts map[string]*Account `json:"accounts,omitempty"`
}

// Domain is one domain we host mail for.
type Domain struct {
	// Disabled stops mail for this domain without removing it, which is what
	// the SMTP server needs to answer a temporary refusal rather than "no such
	// domain" — the difference between a tenant being suspended and never
	// having existed.
	Disabled bool `json:"disabled,omitempty"`

	LocalpartCaseSensitive      bool     `json:"localpart_case_sensitive,omitempty"`
	LocalpartCatchallSeparators []string `json:"localpart_catchall_separators,omitempty"`

	// Mailbox is where mail for an address in this domain is filed when the
	// address itself names none. Empty means the server's own default.
	Mailbox string `json:"mailbox,omitempty"`

	// Rulesets apply to every address in the domain that declares none of its
	// own.
	Rulesets []Ruleset `json:"rulesets,omitempty"`

	// Addresses are the localparts in this domain that are NOT subjects: role
	// addresses, reporting addresses, and anything else that belongs to the
	// deployment rather than to a person. An entry here is authoritative and
	// skips the identity lookup entirely.
	Addresses map[string]*Address `json:"addresses,omitempty"`

	// Aliases expand one address to several accounts.
	Aliases map[string]*Alias `json:"aliases,omitempty"`

	// Catchall names the account that receives mail for every localpart in
	// this domain that nothing else matched. Empty means there is none, and an
	// unmatched address does not exist.
	Catchall string `json:"catchall,omitempty"`

	DKIM []Selector `json:"dkim,omitempty"`
}

// Address is one configured, non-person address.
type Address struct {
	Account  string    `json:"account"`
	Mailbox  string    `json:"mailbox,omitempty"`
	Rulesets []Ruleset `json:"rulesets,omitempty"`

	// SMTPError refuses mail for this address with a configured line. The
	// server accepts only two codes here; this package does not parse it, so
	// that the one place that decides which codes are sendable stays in the
	// mail server.
	SMTPError                    string `json:"smtp_error,omitempty"`
	MessageAuthRequiredSMTPError string `json:"message_auth_required_smtp_error,omitempty"`

	HostTLSReports   bool `json:"host_tls_reports,omitempty"`
	DomainTLSReports bool `json:"domain_tls_reports,omitempty"`
}

// Alias expands one address into several accounts.
type Alias struct {
	PostPublic   bool      `json:"post_public,omitempty"`
	AllowMsgFrom bool      `json:"allow_msg_from,omitempty"`
	Members      []*Member `json:"members"`
}

// Member is one recipient of an alias.
type Member struct {
	Address string `json:"address"`
	Account string `json:"account"`
	Mailbox string `json:"mailbox,omitempty"`
}

// Ruleset files mail into a mailbox when it matches. The regular expressions
// are carried as written: compiling them is the mail server's job, and a
// pattern that does not compile must cost its own rule rather than the whole
// answer.
type Ruleset struct {
	Mailbox            string      `json:"mailbox"`
	SMTPMailFromRegexp string      `json:"smtp_mail_from_regexp,omitempty"`
	MsgFromRegexp      string      `json:"msg_from_regexp,omitempty"`
	HeadersRegexp      [][2]string `json:"headers_regexp,omitempty"`
	VerifiedDNSDomain  string      `json:"verified_dns_domain,omitempty"`
	ListAllowDNSDomain string      `json:"list_allow_dns_domain,omitempty"`
	IsForward          bool        `json:"is_forward,omitempty"`
}

// Selector is one DKIM signing key.
//
// PrivateKeyRef names another key of the SAME Secret holding the PKCS#8 PEM;
// Load resolves it into PrivateKeyPEM and the document itself never carries
// key material. That keeps the key where an operator already manages keys, and
// it means a leaked copy of the document is not a leaked signing key.
type Selector struct {
	Selector      string   `json:"selector"`
	Hash          string   `json:"hash"`
	Headers       []string `json:"headers,omitempty"`
	SealHeaders   bool     `json:"seal_headers,omitempty"`
	HeaderRelaxed bool     `json:"header_relaxed,omitempty"`
	BodyRelaxed   bool     `json:"body_relaxed,omitempty"`

	PrivateKeyRef string `json:"private_key_ref,omitempty"`
	PrivateKeyPEM string `json:"private_key_pem,omitempty"`
}

// Account is the per-account mail policy that is configuration rather than
// identity. Whether the account EXISTS is not answered here.
type Account struct {
	// FromIDLoginAddresses are the addresses this account may use as a
	// unique-per-recipient From, for delivery-failure attribution.
	FromIDLoginAddresses []string `json:"fromid_login_addresses,omitempty"`

	// LoginDisabled refuses submission for this account with this reason,
	// independently of whether the subject is revoked. Empty means the
	// subject store decides.
	LoginDisabled string `json:"login_disabled,omitempty"`
}

// ErrNoDirectory means the Secret carries no document. It is distinct from a
// malformed one: a deployment that hosts no mail is not misconfigured.
var ErrNoDirectory = errors.New("mail: secret has no directory document")

// Load reads the directory document out of a Secret, resolving each DKIM
// selector's privateKeyRef against the same Secret.
//
// Every validation here is a validation the SMTP server would otherwise
// discover one message at a time: a domain name that is not lowercase would
// never match a lookup, a selector without a key would sign nothing, an alias
// without members would accept mail and deliver it nowhere.
func Load(secret corev1.Secret) (*Directory, error) {
	raw, ok := secret.Data[DirectoryKey]
	if !ok || len(raw) == 0 {
		return nil, ErrNoDirectory
	}

	var d Directory
	if err := yaml.UnmarshalStrict(raw, &d); err != nil {
		return nil, fmt.Errorf("mail: parsing %s: %w", DirectoryKey, err)
	}
	if len(d.Domains) == 0 {
		return nil, fmt.Errorf("mail: %s declares no domains", DirectoryKey)
	}

	for name, dom := range d.Domains {
		if dom == nil {
			return nil, fmt.Errorf("mail: domain %q is empty", name)
		}
		if name != strings.ToLower(name) {
			// Lookups arrive as the A-label, which is lowercase. An
			// upper-case key here would simply never be found.
			return nil, fmt.Errorf("mail: domain %q must be lowercase", name)
		}
		if len(dom.LocalpartCatchallSeparators) > maxSeparators {
			return nil, fmt.Errorf("mail: domain %q declares %d catchall separators, at most %d",
				name, len(dom.LocalpartCatchallSeparators), maxSeparators)
		}
		for _, sep := range dom.LocalpartCatchallSeparators {
			if sep == "" {
				return nil, fmt.Errorf("mail: domain %q has an empty catchall separator", name)
			}
		}
		for lp, addr := range dom.Addresses {
			if addr == nil || addr.Account == "" {
				return nil, fmt.Errorf("mail: address %q@%q names no account", lp, name)
			}
		}
		for lp, alias := range dom.Aliases {
			if alias == nil || len(alias.Members) == 0 {
				// An alias with no members accepts mail and delivers it
				// nowhere, which is worse than refusing it.
				return nil, fmt.Errorf("mail: alias %q@%q has no members", lp, name)
			}
			for i, m := range alias.Members {
				if m == nil || m.Address == "" || m.Account == "" {
					return nil, fmt.Errorf("mail: alias %q@%q member %d needs an address and an account", lp, name, i)
				}
			}
			if _, dup := dom.Addresses[lp]; dup {
				return nil, fmt.Errorf("mail: %q@%q is both an address and an alias", lp, name)
			}
		}
		for i := range dom.DKIM {
			sel := &dom.DKIM[i]
			if sel.Selector == "" {
				return nil, fmt.Errorf("mail: domain %q has a dkim entry with no selector", name)
			}
			if sel.PrivateKeyPEM != "" {
				return nil, fmt.Errorf("mail: domain %q selector %q must use private_key_ref, not an inline key",
					name, sel.Selector)
			}
			if sel.PrivateKeyRef == "" {
				return nil, fmt.Errorf("mail: domain %q selector %q has no private_key_ref", name, sel.Selector)
			}
			pem, ok := secret.Data[sel.PrivateKeyRef]
			if !ok || len(pem) == 0 {
				return nil, fmt.Errorf("mail: domain %q selector %q references key %q, which this secret does not carry",
					name, sel.Selector, sel.PrivateKeyRef)
			}
			sel.PrivateKeyPEM = string(pem)
		}
	}
	return &d, nil
}

// Domain returns the configuration for a domain, and whether we host mail for
// it at all. name is the A-label, lowercase.
func (d *Directory) Domain(name string) (*Domain, bool) {
	if d == nil {
		return nil, false
	}
	dom, ok := d.Domains[strings.ToLower(name)]
	return dom, ok && dom != nil
}

// Account returns the configured mail policy for an account. A missing entry
// is not an error: an account with no policy is the common case, and whether
// it exists is the identity store's answer, not this one's.
func (d *Directory) Account(name string) *Account {
	if d == nil {
		return nil
	}
	return d.Accounts[name]
}

// CanonicalLocalpart applies the domain's case and catchall rules, giving the
// localpart that identifies the mailbox: the part before the first separator,
// lowercased unless the domain is case-sensitive.
//
// This is what makes "pierre+lists@example.com" and "pierre@example.com" the
// same recipient, and it has to be applied before the identity lookup — the
// subject store knows the person, not their tags.
func (dom *Domain) CanonicalLocalpart(lp string) string {
	if !dom.LocalpartCaseSensitive {
		lp = strings.ToLower(lp)
	}
	for _, sep := range dom.LocalpartCatchallSeparators {
		if i := strings.Index(lp, sep); i >= 0 {
			lp = lp[:i]
		}
	}
	return lp
}

// DefaultDestination is the destination for an address in this domain that
// declares none of its own.
func (dom *Domain) DefaultDestination(account string) *Address {
	return &Address{Account: account, Mailbox: dom.Mailbox, Rulesets: dom.Rulesets}
}
