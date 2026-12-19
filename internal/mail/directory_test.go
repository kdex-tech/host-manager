package mail

import (
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func secretWith(doc string, extra map[string]string) corev1.Secret {
	data := map[string][]byte{}
	if doc != "" {
		data[DirectoryKey] = []byte(doc)
	}
	for k, v := range extra {
		data[k] = []byte(v)
	}
	return corev1.Secret{Data: data}
}

const goodDoc = `
domains:
  example.com:
    mailbox: Inbox
    localpart_catchall_separators: ["+", "-"]
    catchall: pierre@example.com
    addresses:
      abuse:
        account: ops@example.com
        mailbox: Abuse
      noreply:
        account: ops@example.com
        smtp_error: "550 this address does not accept mail"
    aliases:
      team:
        allow_msg_from: true
        members:
          - address: pierre@example.com
            account: pierre@example.com
          - address: ops@example.com
            account: ops@example.com
            mailbox: Team
    dkim:
      - selector: 2026a
        hash: sha256
        header_relaxed: true
        body_relaxed: true
        private_key_ref: dkim-2026a.pem
  other.example:
    disabled: true
accounts:
  ops@example.com:
    fromid_login_addresses: [ops@example.com]
    login_disabled: "role account, no submission"
`

func TestLoadGood(t *testing.T) {
	d, err := Load(secretWith(goodDoc, map[string]string{"dkim-2026a.pem": "-----BEGIN PRIVATE KEY-----\nxx\n-----END PRIVATE KEY-----\n"}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	dom, ok := d.Domain("EXAMPLE.COM")
	if !ok {
		t.Fatal("expected example.com to be hosted, case-insensitively")
	}
	if dom.Mailbox != "Inbox" || dom.Catchall != "pierre@example.com" {
		t.Errorf("domain: mailbox=%q catchall=%q", dom.Mailbox, dom.Catchall)
	}
	if len(dom.DKIM) != 1 || !strings.Contains(dom.DKIM[0].PrivateKeyPEM, "BEGIN PRIVATE KEY") {
		t.Errorf("dkim key was not resolved from the secret: %+v", dom.DKIM)
	}
	if dom.Addresses["abuse"].Mailbox != "Abuse" {
		t.Errorf("abuse@: %+v", dom.Addresses["abuse"])
	}
	if got := len(dom.Aliases["team"].Members); got != 2 {
		t.Errorf("alias team has %d members, want 2", got)
	}
	if other, ok := d.Domain("other.example"); !ok || !other.Disabled {
		t.Errorf("other.example: ok=%v disabled=%v", ok, other != nil && other.Disabled)
	}
	if _, ok := d.Domain("nope.example"); ok {
		t.Error("a domain not in the document must not be hosted")
	}
	if acct := d.Account("ops@example.com"); acct == nil || acct.LoginDisabled == "" {
		t.Errorf("ops account: %+v", acct)
	}
	if d.Account("pierre@example.com") != nil {
		t.Error("an account with no configured policy must answer nil, not an empty record")
	}
}

// A deployment that hosts no mail is not misconfigured, and must be told apart
// from one whose document is broken.
func TestLoadNoDocument(t *testing.T) {
	if _, err := Load(secretWith("", nil)); !errors.Is(err, ErrNoDirectory) {
		t.Fatalf("got %v, want ErrNoDirectory", err)
	}
}

func TestLoadRejects(t *testing.T) {
	key := map[string]string{"dkim-2026a.pem": "pem"}
	cases := []struct {
		name, doc, want string
		extra           map[string]string
	}{{
		name: "no domains",
		doc:  "accounts: {}\n",
		want: "declares no domains",
	}, {
		// A lookup arrives lowercase, so an upper-case key would simply never
		// be found: silently, and only for that one domain's mail.
		name: "uppercase domain",
		doc:  "domains:\n  Example.com:\n    mailbox: Inbox\n",
		want: "must be lowercase",
	}, {
		name: "alias with no members",
		doc:  "domains:\n  example.com:\n    aliases:\n      team: {}\n",
		want: "has no members",
	}, {
		name: "alias member missing an account",
		doc:  "domains:\n  example.com:\n    aliases:\n      team:\n        members:\n          - address: a@example.com\n",
		want: "needs an address and an account",
	}, {
		name: "address with no account",
		doc:  "domains:\n  example.com:\n    addresses:\n      abuse: {}\n",
		want: "names no account",
	}, {
		name: "address and alias collide",
		doc: "domains:\n  example.com:\n    addresses:\n      team:\n        account: a@example.com\n" +
			"    aliases:\n      team:\n        members:\n          - address: a@example.com\n            account: a@example.com\n",
		want: "both an address and an alias",
	}, {
		name: "dkim with no selector",
		doc:  "domains:\n  example.com:\n    dkim:\n      - hash: sha256\n        private_key_ref: dkim-2026a.pem\n",
		want: "dkim entry with no selector",
	}, {
		name: "dkim with no key ref",
		doc:  "domains:\n  example.com:\n    dkim:\n      - selector: s\n        hash: sha256\n",
		want: "no private_key_ref",
	}, {
		// Key material in the document would be key material in every copy of
		// it; the ref keeps it in its own Secret entry.
		name:  "inline dkim key",
		doc:   "domains:\n  example.com:\n    dkim:\n      - selector: s\n        private_key_pem: inline\n",
		want:  "must use private_key_ref",
		extra: key,
	}, {
		name: "dangling dkim key ref",
		doc:  "domains:\n  example.com:\n    dkim:\n      - selector: s\n        private_key_ref: missing.pem\n",
		want: "which this secret does not carry",
	}, {
		name: "empty catchall separator",
		doc:  "domains:\n  example.com:\n    localpart_catchall_separators: [\"\"]\n",
		want: "empty catchall separator",
	}, {
		name: "too many catchall separators",
		doc:  "domains:\n  example.com:\n    localpart_catchall_separators: [\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\"]\n",
		want: "at most 8",
	}, {
		// A typo in a field name would otherwise be accepted and ignored, and
		// the first sign of it would be mail filed somewhere unexpected.
		name: "unknown field",
		doc:  "domains:\n  example.com:\n    mailboxx: Inbox\n",
		want: "parsing directory",
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := tc.extra
			if extra == nil {
				extra = key
			}
			_, err := Load(secretWith(tc.doc, extra))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
}

func TestCanonicalLocalpart(t *testing.T) {
	cases := []struct {
		name          string
		caseSensitive bool
		seps          []string
		in, want      string
	}{
		{name: "lowercased by default", in: "Pierre", want: "pierre"},
		{name: "case kept when sensitive", caseSensitive: true, in: "Pierre", want: "Pierre"},
		{name: "separator strips the tag", seps: []string{"+"}, in: "pierre+lists", want: "pierre"},
		{name: "first separator wins", seps: []string{"+", "-"}, in: "pierre-a+b", want: "pierre"},
		{name: "separator with no tag", seps: []string{"+"}, in: "pierre", want: "pierre"},
		// Applied after lowercasing, so a tag cannot smuggle in case.
		{name: "lowercase then strip", seps: []string{"+"}, in: "Pierre+Lists", want: "pierre"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dom := &Domain{LocalpartCaseSensitive: tc.caseSensitive, LocalpartCatchallSeparators: tc.seps}
			if got := dom.CanonicalLocalpart(tc.in); got != tc.want {
				t.Errorf("CanonicalLocalpart(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// A nil Directory is the "this deployment hosts no mail" state, and every
// lookup on it must answer no rather than panic: the endpoints are registered
// whether or not a Secret exists.
func TestNilDirectory(t *testing.T) {
	var d *Directory
	if _, ok := d.Domain("example.com"); ok {
		t.Error("a nil directory hosts nothing")
	}
	if d.Account("a@example.com") != nil {
		t.Error("a nil directory knows no accounts")
	}
}

func TestDefaultDestination(t *testing.T) {
	dom := &Domain{Mailbox: "Inbox", Rulesets: []Ruleset{{Mailbox: "Lists", IsForward: true}}}
	got := dom.DefaultDestination("pierre@example.com")
	if got.Account != "pierre@example.com" || got.Mailbox != "Inbox" || len(got.Rulesets) != 1 {
		t.Errorf("DefaultDestination = %+v", got)
	}
}
