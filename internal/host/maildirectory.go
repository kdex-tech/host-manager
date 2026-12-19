package host

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	"github.com/kdex-tech/host-manager/internal/mail"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	mailDirectoryDomainPath  = "/-/directory/domain"
	mailDirectoryAddressPath = "/-/directory/address"
	mailDirectoryAccountPath = "/-/directory/account"

	// mailDirectoryCredentialsPath verifies a submission credential. It is a
	// POST because the password is in the body: a query string reaches access
	// logs, proxies and shell history, and this one is a live credential.
	mailDirectoryCredentialsPath = "/-/directory/credentials"

	// mailDirectoryResource gates the directory per DOMAIN: a grant of
	// maildirectory:<domain>:read answers every question about that domain,
	// including the addresses in it and the accounts behind them. The domain is
	// the tenancy boundary the rest of this deployment already uses, and an
	// address is not a usable resourceName anyway — one grant per recipient
	// would put an entitlement check on each RCPT TO.
	mailDirectoryResource = "maildirectory"
	mailDirectoryVerb     = "read"

	// mailDirectoryDKIMVerb gates the DKIM PRIVATE KEYS, which the read verb
	// no longer carries.
	//
	// Everything else here is a question about where mail goes; a signing key
	// is the authority to BE the domain, and the two do not belong behind one
	// grant. They were behind one because one endpoint answered both, and the
	// caller's own hot path made that expensive: the mail server resolves a
	// recipient by canonicalizing it first, which reads this endpoint, so
	// every inbound RCPT TO for a domain we host pulled that domain's private
	// keys across the wire and parked them in the mail server's cache -- on
	// the inbound path, which never signs anything.
	//
	// So the keys are now opt-in per request (?dkim=1) AND gated on their own
	// verb. Three segments, resource:name:verb, which is what the entitlement
	// grammar takes; a fourth component would not parse.
	//
	// OPERATORS: a deployment that signs outbound mail must add
	// maildirectory:<domain>:dkim to the mail server's role binding. Without
	// it the signing fetch is refused outright rather than silently answered
	// without keys, because mail that goes out unsigned because a grant was
	// missed fails DMARC at the far end, days later, as somebody else's bounce.
	mailDirectoryDKIMVerb = "dkim"
)

// mailDirectoryHandler answers what an SMTP server must know before it accepts
// a message: do we host this domain, does this address exist, and what account
// is behind it. See internal/mail for why these questions are host-manager's
// and not a file beside the mail server.
//
// Three endpoints, each answering one lookup, each 404ing when the thing does
// not exist:
//
//	GET  /-/directory/domain?domain=example.com
//	GET  /-/directory/address?addr=pierre@example.com
//	GET  /-/directory/account?name=pierre@example.com
//	POST /-/directory/credentials        {"addr": …, "password": …}
//
// The caller is an SMTP server deciding, inside a transaction, whether to
// accept bytes. That shapes two things about the replies. A 404 is final —
// the address does not exist and the mail is refused — so every other failure
// must NOT be a 404: a directory that cannot answer returns 503, the caller
// defers, and the sender retries. And the domain reply carries DKIM private
// keys, which is why this endpoint is gated and lives on the control plane.
func (hh *HostHandler) mailDirectoryHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if hh.authChecker == nil {
		return // auth disabled: nothing to gate DKIM keys on, so serve nothing
	}

	// Apply Authentication Middleware, then OPT IN to API-token identity -- the
	// same two-step /-/check uses, and for the same reason, except that here it
	// is not a convenience but the only way the endpoint can ever be called.
	//
	// WithAPITokenIdentity is opt-in per route (see internal/auth/middleware.go).
	// Without it, a PASETO PAT on the Authorization header is left anonymous,
	// mailAuthorize reads an empty entitlement set out of the request context,
	// and all four routes answer 401 to every caller. That is what shipped in
	// 0.3.0/0.4.0: the mail daemon holds an API key and nothing else -- it has no
	// session and no interactive login by construction -- so the directory was
	// unreachable by its only possible caller, and the feature was dead code in
	// a released gateway. Registering these with a bare mux.HandleFunc is the
	// bug; the gate itself was always correct.
	//
	// Opting in is bounded and deliberate here. These four are machine-to-machine
	// control-plane endpoints: three read-only lookups, and a credentials POST
	// that only VERIFIES a submitted password. None of them mints a credential,
	// returns a session, or escalates the key -- which is what the warning on
	// WithAPITokenIdentity is about (/-/oauth/authorize, /-/apitokens/mint).
	// Every one stays gated on maildirectory:<domain>:<verb>, so the opt-in
	// grants a key nothing it does not already hold in a role binding.
	patIdentity := func(h http.HandlerFunc) http.Handler {
		return hh.authConfig.WithAPITokenIdentity(hh.authExchanger)(
			hh.authConfig.AddAuthentication(h, hh.authExchanger))
	}
	mux.Handle("GET "+mailDirectoryDomainPath, patIdentity(hh.mailDomainHandler))
	mux.Handle("GET "+mailDirectoryAddressPath, patIdentity(hh.mailAddressHandler))
	mux.Handle("GET "+mailDirectoryAccountPath, patIdentity(hh.mailAccountHandler))
	mux.Handle("POST "+mailDirectoryCredentialsPath, patIdentity(hh.mailCredentialsHandler))

	// Exactly once per HostHandler: this runs on every RebuildMux, and
	// refilling the buckets on each one would hand an attacker a reset.
	hh.mailCredentialLimiterOnce.Do(func() {
		if hh.mailCredentialLimiter == nil {
			hh.mailCredentialLimiter = newCredentialLimiter()
		}
	})

	hh.registerPath(mailDirectoryDomainPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: mailDirectoryDomainPath,
			Paths: map[string]ko.PathItem{
				mailDirectoryDomainPath: {
					Description: "Reports whether this deployment hosts mail for a domain.",
					Get: &openapi.Operation{
						Description: "Answers the domain's mail policy and the metadata of its DKIM " +
							"selectors. 404 when this deployment is not authoritative for it. Gated on " +
							mailDirectoryResource + ":<domain>:" + mailDirectoryVerb + ". The DKIM " +
							"PRIVATE KEYS are returned only for dkim=1, which additionally requires " +
							mailDirectoryResource + ":<domain>:" + mailDirectoryDKIMVerb + ".",
						OperationID: "mail-directory-domain-get",
						Parameters: openapi.Parameters{
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "domain", In: "query", Required: true,
								Description: "The domain, as an A-label.",
								Schema:      openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "dkim", In: "query", Required: false,
								Description: "Set to 1 to include the DKIM private keys, for a caller that signs.",
								Schema:      openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
						},
						Responses: mailDirectoryResponses("{domain, disabled?, localpart_case_sensitive?, localpart_catchall_separators?, dkim?}"),
						Summary:   "Mail domain",
						Tags:      []string{"system", "mail"},
					},
					Summary: "Mail domain",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(mailDirectoryAddressPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: mailDirectoryAddressPath,
			Paths: map[string]ko.PathItem{
				mailDirectoryAddressPath: {
					Description: "Resolves one email address to the account behind it.",
					Get: &openapi.Operation{
						Description: "A configured address answers from the directory Secret; any other " +
							"localpart is resolved against the subject store, so a person's address needs " +
							"no mail configuration at all. 404 when the address does not exist, 503 when " +
							"the subject store could not be asked. Gated on " +
							mailDirectoryResource + ":<domain>:" + mailDirectoryVerb + ".",
						OperationID: "mail-directory-address-get",
						Parameters: openapi.Parameters{
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "addr", In: "query", Required: true,
								Description: "The address, localpart@domain.",
								Schema:      openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
						},
						Responses: mailDirectoryResponses("{canonical_address, account?, mailbox?, rulesets?, alias?}"),
						Summary:   "Mail address",
						Tags:      []string{"system", "mail"},
					},
					Summary: "Mail address",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(mailDirectoryAccountPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: mailDirectoryAccountPath,
			Paths: map[string]ko.PathItem{
				mailDirectoryAccountPath: {
					Description: "Reports the submission policy for one mail account.",
					Get: &openapi.Operation{
						Description: "login_disabled is set when the account is disabled in the directory " +
							"or its subject has been revoked, so a revocation stops submission without a " +
							"second switch to throw. Gated on " +
							mailDirectoryResource + ":<domain>:" + mailDirectoryVerb + ".",
						OperationID: "mail-directory-account-get",
						Parameters: openapi.Parameters{
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "name", In: "query", Required: true,
								Description: "The account name, which on this platform is an email address.",
								Schema:      openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
						},
						Responses: mailDirectoryResponses("{name, login_disabled?, fromid_login_addresses?}"),
						Summary:   "Mail account",
						Tags:      []string{"system", "mail"},
					},
					Summary: "Mail account",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(mailDirectoryCredentialsPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: mailDirectoryCredentialsPath,
			Paths: map[string]ko.PathItem{
				mailDirectoryCredentialsPath: {
					Description: "Verifies a submission credential without issuing a token.",
					Post: &openapi.Operation{
						Description: "Answers whether a password authenticates a login address. " +
							"200 {ok:false} is a wrong password and 404 is an address that cannot log in: the " +
							"caller refuses the first permanently and the second permanently, and defers on 503, " +
							"so a credential store that cannot be reached never reads as a wrong password. " +
							"No token, session or refresh lineage is created. Gated on " +
							mailDirectoryResource + ":<domain>:" + mailDirectoryVerb + ".",
						OperationID: "mail-directory-credentials-post",
						RequestBody: &openapi.RequestBodyRef{Value: openapi.NewRequestBody().
							WithRequired(true).
							WithDescription("{addr, password}").
							WithContent(openapi.NewContentWithJSONSchema(&openapi.Schema{Type: &openapi.Types{openapi.TypeObject}}))},
						Responses: mailDirectoryResponses("{ok, account?}"),
						Summary:   "Mail credentials",
						Tags:      []string{"system", "mail"},
					},
					Summary: "Mail credentials",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func mailDirectoryResponses(ok string) *openapi.Responses {
	return openapi.NewResponses(
		openapi.WithName("200", &openapi.Response{
			Content:     openapi.NewContentWithSchema(&openapi.Schema{Type: &openapi.Types{openapi.TypeObject}}, []string{"application/json"}),
			Description: new(ok),
		}),
		openapi.WithStatus(400, &openapi.ResponseRef{Ref: ko.RespRefBadRequest}),
		openapi.WithStatus(401, &openapi.ResponseRef{Ref: ko.RespRefUnauthorized}),
		openapi.WithStatus(404, &openapi.ResponseRef{Ref: ko.RespRefNotFound}),
	)
}

// ---------- the wire format ----------
//
// These are the SMTP server's types, not ours, and the names are its names.
// internal/mail's document uses the same spellings deliberately: what an
// operator writes is what the endpoint answers.

type mailDomainReply struct {
	Domain                      string          `json:"domain"`
	Disabled                    bool            `json:"disabled,omitempty"`
	LocalpartCaseSensitive      bool            `json:"localpart_case_sensitive,omitempty"`
	LocalpartCatchallSeparators []string        `json:"localpart_catchall_separators,omitempty"`
	DKIM                        []mailDKIMReply `json:"dkim,omitempty"`
}

type mailDKIMReply struct {
	Selector      string   `json:"selector"`
	Hash          string   `json:"hash"`
	Headers       []string `json:"headers,omitempty"`
	SealHeaders   bool     `json:"seal_headers,omitempty"`
	HeaderRelaxed bool     `json:"header_relaxed,omitempty"`
	BodyRelaxed   bool     `json:"body_relaxed,omitempty"`
	PrivateKeyPEM string   `json:"private_key_pem,omitempty"`
}

type mailAddressReply struct {
	CanonicalAddress             string          `json:"canonical_address"`
	Account                      string          `json:"account,omitempty"`
	Mailbox                      string          `json:"mailbox,omitempty"`
	Rulesets                     []mail.Ruleset  `json:"rulesets,omitempty"`
	SMTPError                    string          `json:"smtp_error,omitempty"`
	MessageAuthRequiredSMTPError string          `json:"message_auth_required_smtp_error,omitempty"`
	HostTLSReports               bool            `json:"host_tls_reports,omitempty"`
	DomainTLSReports             bool            `json:"domain_tls_reports,omitempty"`
	Alias                        *mailAliasReply `json:"alias,omitempty"`
}

type mailAliasReply struct {
	LocalpartStr string            `json:"localpart"`
	Domain       string            `json:"domain"`
	PostPublic   bool              `json:"post_public,omitempty"`
	AllowMsgFrom bool              `json:"allow_msg_from,omitempty"`
	Members      []mailMemberReply `json:"members"`
}

type mailMemberReply struct {
	Address string `json:"address"`
	Account string `json:"account"`
	Mailbox string `json:"mailbox,omitempty"`
}

// mailCredentialsReply is deliberately not an HTTP status.
//
// A wrong password and an unreachable credential store must not be the same
// answer -- the caller turns one into a permanent SMTP refusal and the other
// into "try again later" -- and the obvious shape, 401 for a wrong password,
// leaves nowhere to put the third answer that is not easily confused with it.
// So the verdict is in the body and the statuses are kept for the two things
// that are not verdicts: 404 for an address that cannot log in at all, and 503
// for a store that could not answer.
type mailCredentialsReply struct {
	OK      bool   `json:"ok"`
	Account string `json:"account,omitempty"`
}

type mailAccountReply struct {
	Name                 string   `json:"name"`
	LoginDisabled        string   `json:"login_disabled,omitempty"`
	FromIDLoginAddresses []string `json:"fromid_login_addresses,omitempty"`
}

// ---------- the handlers ----------

func (hh *HostHandler) mailDomainHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if name == "" {
		http.Error(w, "domain is required", http.StatusBadRequest)
		return
	}
	if !hh.mailAuthorize(w, r, name) {
		return
	}
	// The signing keys are a second question, asked for explicitly and gated
	// on its own verb. See mailDirectoryDKIMVerb.
	wantDKIM := r.URL.Query().Get("dkim") == "1"
	if wantDKIM && !hh.mailAuthorizeVerb(w, r, name, mailDirectoryDKIMVerb) {
		return
	}

	dir, have := hh.mailDirectoryOrUnavailable(w, r)
	if !have {
		return
	}
	dom, ok := dir.Domain(name)
	if !ok {
		http.NotFound(w, r)
		return
	}

	reply := mailDomainReply{
		Domain:                      name,
		Disabled:                    dom.Disabled,
		LocalpartCaseSensitive:      dom.LocalpartCaseSensitive,
		LocalpartCatchallSeparators: dom.LocalpartCatchallSeparators,
	}
	for _, sel := range dom.DKIM {
		// The selector metadata is routing-ish -- which selectors exist, how
		// they canonicalize -- and stays on the read verb. The key does not.
		rep := mailDKIMReply{
			Selector:      sel.Selector,
			Hash:          sel.Hash,
			Headers:       sel.Headers,
			SealHeaders:   sel.SealHeaders,
			HeaderRelaxed: sel.HeaderRelaxed,
			BodyRelaxed:   sel.BodyRelaxed,
		}
		if wantDKIM {
			rep.PrivateKeyPEM = sel.PrivateKeyPEM
		}
		reply.DKIM = append(reply.DKIM, rep)
	}
	writeMailJSON(w, reply)
}

func (hh *HostHandler) mailAddressHandler(w http.ResponseWriter, r *http.Request) {
	addr := strings.TrimSpace(r.URL.Query().Get("addr"))
	lp, domName, ok := splitMailAddress(addr)
	if !ok {
		http.Error(w, "addr must be localpart@domain", http.StatusBadRequest)
		return
	}
	if !hh.mailAuthorize(w, r, domName) {
		return
	}
	dir, have := hh.mailDirectoryOrUnavailable(w, r)
	if !have {
		return
	}
	dom, hosted := dir.Domain(domName)
	if !hosted {
		http.NotFound(w, r)
		return
	}

	// The caller canonicalizes before asking, having read this domain's rules
	// from the domain endpoint. Doing it again is idempotent and makes the
	// endpoint correct for a caller that did not.
	canonLP := dom.CanonicalLocalpart(lp)
	canonical := canonLP + "@" + domName

	// An alias is configuration and wins over a subject of the same name: it
	// was written down on purpose, and a person who shadows it would silently
	// take the list's mail.
	if alias, found := dom.Aliases[canonLP]; found {
		reply := mailAddressReply{
			CanonicalAddress: canonical,
			Alias: &mailAliasReply{
				LocalpartStr: canonLP,
				Domain:       domName,
				PostPublic:   alias.PostPublic,
				AllowMsgFrom: alias.AllowMsgFrom,
			},
		}
		for _, m := range alias.Members {
			reply.Alias.Members = append(reply.Alias.Members, mailMemberReply{
				Address: m.Address, Account: m.Account, Mailbox: m.Mailbox,
			})
		}
		writeMailJSON(w, reply)
		return
	}

	// A configured address is one that belongs to the deployment rather than
	// to a person: abuse@, dmarc-reports@, a tenant's role address.
	if cfg, found := dom.Addresses[canonLP]; found {
		writeMailJSON(w, mailAddressFrom(canonical, cfg))
		return
	}

	// Otherwise this is a person, and whether they exist is the subject
	// store's answer. This is the join the whole design rests on: no copy of
	// the user list lives here, so none can go stale.
	exists, err := hh.mailSubjectExists(r.Context(), canonical)
	if err != nil {
		// NOT a 404. The address may well exist, and a 404 refuses the mail
		// outright; 503 makes the caller defer and the sender retry. Same
		// choice the capability mint makes on this call.
		logf.FromContext(r.Context()).Error(err, "mail directory: subject store unavailable", "address", canonical)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if exists {
		writeMailJSON(w, mailAddressFrom(canonical, dom.DefaultDestination(canonical)))
		return
	}

	// Nobody owns the localpart, so the domain's catchall gets it, if it has
	// one. The canonical address is the catchall's own, which is what makes
	// every unmatched localpart converge on one mailbox.
	if dom.Catchall != "" {
		writeMailJSON(w, mailAddressFrom("@"+domName, dom.DefaultDestination(dom.Catchall)))
		return
	}
	http.NotFound(w, r)
}

func (hh *HostHandler) mailAccountHandler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	// An account name is an email address on this platform, so its domain is
	// the grant that covers it. A name that is not an address is gated on
	// itself rather than on a domain nobody holds.
	gateName := name
	if _, dom, ok := splitMailAddress(name); ok {
		gateName = dom
	}
	if !hh.mailAuthorize(w, r, gateName) {
		return
	}

	// NOT mailDirectoryOrUnavailable, unlike every other endpoint here. Whether
	// an account exists is the SUBJECT STORE's fact, not the directory's: the
	// directory only adds an optional policy on top (Directory.Account is
	// nil-safe and reports none). So this question is still answerable with no
	// directory at all, and deferring it would make a deployment that has not
	// yet reconciled its mail Secret unable to answer something it fully knows.
	dir := hh.mailDirectory()
	cfg := dir.Account(name)

	// The account exists if it is configured or if the subject store knows it.
	// A configured account is checked first so a role account -- one that
	// submits mail but is nobody's login -- resolves without a subject.
	exists := cfg != nil
	if !exists {
		var err error
		if exists, err = hh.mailSubjectExists(r.Context(), name); err != nil {
			logf.FromContext(r.Context()).Error(err, "mail directory: subject store unavailable", "account", name)
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
	}
	if !exists {
		http.NotFound(w, r)
		return
	}

	reply := mailAccountReply{Name: name}
	if cfg != nil {
		reply.LoginDisabled = cfg.LoginDisabled
		reply.FromIDLoginAddresses = cfg.FromIDLoginAddresses
	}
	// A revoked subject must not be able to submit mail. Reporting it here
	// rather than relying on the account's own switch means a revocation --
	// one action, in one place -- stops submission too, instead of leaving a
	// second switch for an operator to remember.
	if reply.LoginDisabled == "" && hh.mailSubjectRevoked(r, name) {
		reply.LoginDisabled = "subject revoked"
	}
	writeMailJSON(w, reply)
}

// mailCredentialsHandler verifies one submission credential.
//
// The order is the contract. Existence is established first, password-lessly,
// because that question has a trustworthy three-way answer: known, not known,
// or could not ask. The password check does not -- the credential chain folds a
// backend's transport failure into the same error as a wrong password, which
// auth.VerifyPassword documents -- so it is only ever asked about a subject the
// store has just confirmed it knows. A false after that is a wrong password,
// which is the one reading that is safe to give the caller.
//
// Nothing here logs the password, and the reply carries no Set-Cookie, no
// token and no session: the caller is a mail server authenticating somebody
// else's protocol, and all it needs is the verdict.
func (hh *HostHandler) mailCredentialsHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Addr     string `json:"addr"`
		Password string `json:"password"`
	}
	// A credential body is small; a large one is a mistake or an attempt.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		http.Error(w, "body must be {addr, password}", http.StatusBadRequest)
		return
	}
	lp, domName, ok := splitMailAddress(strings.TrimSpace(req.Addr))
	if !ok {
		http.Error(w, "addr must be localpart@domain", http.StatusBadRequest)
		return
	}
	if !hh.mailAuthorize(w, r, domName) {
		return
	}
	dir, have := hh.mailDirectoryOrUnavailable(w, r)
	if !have {
		return
	}
	dom, hosted := dir.Domain(domName)
	if !hosted {
		http.NotFound(w, r)
		return
	}
	canonLP := dom.CanonicalLocalpart(lp)
	canonical := canonLP + "@" + domName

	// Spend the budget here, before the subject-store probe and before the
	// verification that fires a login event at every subscribed hook -- the
	// expensive half of this request is everything after this line. 429 is
	// deliberately neither of the endpoint's two verdicts: the mail server
	// turns anything that is not a 200 or a 404 into a 454, so a throttled
	// client is told to come back rather than told its password is wrong.
	// See maildirectory_limiter.go for why this throttles and never locks out.
	if cl := hh.mailCredentialLimiter; cl != nil {
		if ok, retryAfter := cl.allow(canonical); !ok {
			writeMailRateLimited(w, retryAfter)
			return
		}
	}

	// An alias is a list, not a login. It has no credential anywhere, and
	// treating it as one would let a member's password send as the list.
	if _, found := dom.Aliases[canonLP]; found {
		http.NotFound(w, r)
		return
	}

	// A login address is a person's. A configured address -- abuse@, a role
	// address -- routes mail to an account but is nobody's credential, so it
	// is not resolved here: the subject store is the only thing that can
	// authenticate anyone.
	exists, err := hh.mailSubjectExists(r.Context(), canonical)
	if err != nil {
		// NOT a 404 and NOT a wrong password: the subject may well exist.
		logf.FromContext(r.Context()).Error(err, "mail credentials: subject store unavailable", "address", canonical)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if !exists {
		http.NotFound(w, r)
		return
	}

	hh.mu.RLock()
	exchanger := hh.authExchanger
	hh.mu.RUnlock()
	if exchanger == nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	verified, err := exchanger.VerifyPassword(r.Context(), canonical, req.Password, auth.AuthMethodSMTP)
	if err != nil {
		// This deployment's own failure -- local auth off, or a credential
		// source that named no subject -- and not the caller's.
		logf.FromContext(r.Context()).Error(err, "mail credentials: cannot verify", "address", canonical)
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	reply := mailCredentialsReply{OK: verified}
	if verified {
		reply.Account = canonical
	}
	writeMailJSON(w, reply)
}

// ---------- shared ----------

// mailDirectory reads the published directory under the same lock every other
// reconciled field is read under.
func (hh *HostHandler) mailDirectory() *mail.Directory {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.mailDir
}

// mailDirectoryOrUnavailable is the only way the endpoints may reach the
// directory. It returns the reconciled directory, or writes 503 and reports
// false when there is none.
//
// A nil directory is NOT "we do not host that domain". It is "this gateway
// cannot answer the question": no mail-directory Secret exists yet, it failed
// to parse, or reconciliation has not reached this handler. Letting that fall
// through to Directory.Domain -- which is nil-safe and reports (nil, false) --
// turned every such case into a 404, and a 404 on this endpoint is FINAL: the
// SMTP caller refuses the message with a 5xx and the sender never retries. A
// deployment whose Secret was missing, late, or malformed therefore bounced
// mail for domains it really does serve, permanently, with no error anywhere
// but the sender's inbox.
//
// 503 is the fail-safe direction and it costs nothing in the other case. If
// the deployment genuinely hosts no mail then no daemon is asking, so nobody
// sees the 503; if the directory is merely absent or late, the sender defers
// and retries and the mail survives. The asymmetry is the whole reason this
// endpoint's contract reads "404 is final, so everything uncertain is 503".
func (hh *HostHandler) mailDirectoryOrUnavailable(w http.ResponseWriter, r *http.Request) (*mail.Directory, bool) {
	dir := hh.mailDirectory()
	if dir == nil {
		logf.FromContext(r.Context()).Info(
			"mail directory: no directory is loaded, so the answer is unknown; deferring rather than refusing")
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return nil, false
	}
	return dir, true
}

// SetMailDirectory publishes a reconciled mail directory, or nil when the
// deployment hosts no mail. It is a setter of its own rather than another
// SetHost parameter: the endpoints read it per request, so it needs no
// ordering against the mux rebuild, and SetHost's positional signature is
// already long enough that adding to it is a worse trade than one more
// method.
func (hh *HostHandler) SetMailDirectory(dir *mail.Directory) {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	hh.mailDir = dir
}

// mailAuthorize gates on maildirectory:<name>:read, BEFORE any lookup, so a
// denial never tells the caller whether we host that domain.
func (hh *HostHandler) mailAuthorize(w http.ResponseWriter, r *http.Request, name string) bool {
	return hh.mailAuthorizeVerb(w, r, name, mailDirectoryVerb)
}

// mailAuthorizeVerb is mailAuthorize for one named verb. Everything the
// directory answers is on :read; the DKIM private keys are on :dkim.
func (hh *HostHandler) mailAuthorizeVerb(w http.ResponseWriter, r *http.Request, name, verb string) bool {
	if _, ok := auth.GetAuthContext(r.Context()); !ok {
		denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
		return false
	}
	held := hh.authChecker.GetParsedEntitlements(r.Context())
	ok, err := hh.authChecker.VerifyResourceParsedEntitlements(
		mailDirectoryResource, name, held, hh.authChecker.ParseRequirements(nil), verb)
	if err != nil {
		logf.FromContext(r.Context()).Error(err, "mail directory authorization check failed", "name", name, "verb", verb)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return false
	}
	if !ok {
		denial.Write(w, r, denial.Opts{
			Outcome: denial.Classify(r.Context(), hh.authChecker, held, mailDirectoryResource, name, verb),
			Issuer:  hh.issuerAddress(),
		})
		return false
	}
	return true
}

// mailSubjectExists asks the subject store, password-lessly, whether it knows
// this identity.
//
// It reports (false, nil) only when every configured lookup could answer and
// none knew the subject. Anything else -- a backend that could not be reached,
// or one that cannot answer the question at all -- is an error, which the
// caller turns into a 503 and a deferred message rather than a 404 and a
// refusal. A person's mail must not be refused because we could not look them
// up.
//
// This asks auth.SubjectKnower, NOT ResolveSubjectClaimsLive. The claims
// resolver answers "what data-driven grants does this subject have", which a
// Secret-backed store correctly has nothing to say about -- so reading its nil
// as "no such subject" 404'd every user of a deployment provisioned by
// scripts/add-user.py, which is this appliance. See
// internal/auth/subject_known.go.
func (hh *HostHandler) mailSubjectExists(ctx context.Context, identity string) (bool, error) {
	hh.mu.RLock()
	exchanger := hh.authExchanger
	hh.mu.RUnlock()
	if exchanger == nil {
		return false, auth.ErrSubjectUnknowable
	}
	// The request's context, so a lookup is abandoned when the caller is. An
	// SMTP server gives up on this request after a few seconds and the sender
	// retries; without the context each retry left a backend lookup running
	// here, holding a socket nobody was waiting for.
	return exchanger.KnowsSubject(ctx, identity)
}

// mailSubjectRevoked reports whether this subject has been revoked on this
// host. A revocation store that cannot be read answers false: the account's
// own LoginDisabled still applies, and refusing every submission because the
// revocation list is unreadable would be a worse failure than briefly
// honouring a revoked login, which the credential check itself still catches.
func (hh *HostHandler) mailSubjectRevoked(r *http.Request, subject string) bool {
	hh.mu.RLock()
	cfg := hh.authConfig
	hh.mu.RUnlock()
	if cfg == nil || cfg.TokenManager == nil {
		return false
	}
	// A zero issue time asks "was this subject ever revoked", which is the
	// question here -- not "was this particular credential issued before the
	// cutoff", which is what the credential paths ask.
	revoked, err := cfg.TokenManager.SubjectRevokedSince(r.Context(), subject, time.Time{})
	if err != nil {
		logf.FromContext(r.Context()).Error(err, "mail directory: could not read revocations", "subject", subject)
		return false
	}
	return revoked
}

func mailAddressFrom(canonical string, a *mail.Address) mailAddressReply {
	return mailAddressReply{
		CanonicalAddress:             canonical,
		Account:                      a.Account,
		Mailbox:                      a.Mailbox,
		Rulesets:                     a.Rulesets,
		SMTPError:                    a.SMTPError,
		MessageAuthRequiredSMTPError: a.MessageAuthRequiredSMTPError,
		HostTLSReports:               a.HostTLSReports,
		DomainTLSReports:             a.DomainTLSReports,
	}
}

// splitMailAddress splits localpart@domain on the LAST '@', which is where a
// quoted localpart may legitimately contain one, and lowercases the domain.
func splitMailAddress(addr string) (localpart, domain string, ok bool) {
	i := strings.LastIndex(addr, "@")
	if i <= 0 || i == len(addr)-1 {
		return "", "", false
	}
	return addr[:i], strings.ToLower(addr[i+1:]), true
}

func writeMailJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Every answer decides where one message is filed, and the caller keeps
	// its own short cache deliberately. Nothing in between should keep one
	// longer than that.
	w.Header().Set("Cache-Control", "private, no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// writeMailRateLimited answers a throttled credential check.
//
// 429 and not 503: a 503 says this deployment is broken, and an operator
// reading the mail server's logs should be able to tell "we are refusing you
// on purpose" from "we fell over". Both defer the message either way -- the
// mail server turns anything that is not a 200 or a 404 into a 454 -- so the
// distinction costs the sender nothing and tells the operator everything.
func writeMailRateLimited(w http.ResponseWriter, retryAfterSeconds int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	w.Header().Set("Cache-Control", "private, no-store")
	http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
}
