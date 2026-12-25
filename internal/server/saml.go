// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAML 2.0 sign-in (ADR 0144). /auth/saml/TENANT/login sends an
// AuthnRequest with the HTTP-Redirect binding; the identity provider posts
// a signed response to /auth/saml/TENANT/acs, where the signature, issuer,
// recipient, audience, validity window and the request it answers are
// checked before a credential is issued for the mapped role.
// /auth/saml/TENANT/metadata describes cratectl as a service provider.

const (
	samlRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	samlPost     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
)

type samlRelay struct {
	Tenant   string `json:"tenant"`
	Request  string `json:"request"`
	Revision int64  `json:"revision"`
	Expires  int64  `json:"expires"`
}

func (s *Server) samlProvider(ctx context.Context, tenant string, o store.SAMLSettings) (*saml2.SAMLServiceProvider, error) {
	metadata, err := url.Parse(o.IdPMetadataURL)
	if err != nil {
		return nil, err
	}
	origin := metadata.Scheme + "://" + metadata.Host + "/"
	e, err := upstream.New(upstream.Config{URL: origin, Networks: o.Networks}, "", s.PrivateUpstreamNetworks...)
	if err != nil {
		return nil, err
	}
	defer e.Close()
	response, err := e.GetURL(ctx, o.IdPMetadataURL, http.Header{"Accept": {"application/samlmetadata+xml, application/xml"}})
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK {
		return nil, errors.New("the identity provider's metadata is unavailable")
	}
	var descriptor types.EntityDescriptor
	if err := xml.Unmarshal(raw, &descriptor); err != nil || descriptor.IDPSSODescriptor == nil || descriptor.EntityID == "" {
		return nil, errors.New("the identity provider's metadata is unusable")
	}
	sso := ""
	for _, service := range descriptor.IDPSSODescriptor.SingleSignOnServices {
		if service.Binding == samlRedirect && strings.HasPrefix(service.Location, origin) {
			sso = service.Location
		}
	}
	encoded := []string{}
	for _, key := range descriptor.IDPSSODescriptor.KeyDescriptors {
		if key.Use == "" || key.Use == "signing" {
			for _, c := range key.KeyInfo.X509Data.X509Certificates {
				encoded = append(encoded, c.Data)
			}
		}
	}
	certificates, err := crypt.SAMLSigningCertificates(encoded, time.Now())
	if err != nil || sso == "" {
		return nil, errors.New("the identity provider's metadata names no HTTP-Redirect sign-on service under its origin or no current signing certificate")
	}
	entity := s.url("/auth/saml/" + tenant + "/metadata")
	sp := &saml2.SAMLServiceProvider{
		IdentityProviderSSOURL: sso, IdentityProviderSSOBinding: samlRedirect, IdentityProviderIssuer: descriptor.EntityID,
		AssertionConsumerServiceURL: s.url("/auth/saml/" + tenant + "/acs"), ServiceProviderIssuer: entity, AudienceURI: entity,
		IDPCertificateStore: &dsig.MemoryX509CertificateStore{Roots: certificates}, NameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
		MaximumDecompressedBodySize: 1 << 20,
		// An account with no groups carries no attribute statement; the
		// group-to-role mapping below refuses it.
		AllowMissingAttributes: true,
	}
	if s.SAMLEncryption != nil {
		// gosaml2 decrypts encrypted assertions through this key store (in
		// v0.12.0 only through this field, not its replacement); the
		// certificate must be current when it does.
		sp.SPKeyStore = s.SAMLEncryption
		sp.ValidateEncryptionCert = true
	}
	return sp, nil
}

func (s *Server) serveSAML(w http.ResponseWriter, r *http.Request, rest string) {
	tenant, action, _ := strings.Cut(rest, "/")
	if !store.Name.MatchString(tenant) || (action != "login" && action != "acs" && action != "metadata") {
		signInPage(w, 404, "No such sign-in endpoint.")
		return
	}
	if action == "metadata" && r.Method == http.MethodGet {
		entity := s.url("/auth/saml/" + tenant + "/metadata")
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		encryption := ""
		if s.SAMLEncryption != nil {
			// Identity providers encrypt assertions to this certificate with
			// the algorithms listed, which samlEncryption admits.
			encryption = `<md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
				s.SAMLEncryption.Certificate() + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
				`<md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/>` +
				`<md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/></md:KeyDescriptor>`
		}
		io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="`+xmlEscape(entity)+`"><md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`+encryption+`<md:AssertionConsumerService Binding="`+samlPost+`" Location="`+xmlEscape(s.url("/auth/saml/"+tenant+"/acs"))+`" index="0" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>`)
		return
	}
	if (action == "login" && r.Method != http.MethodGet) || (action == "acs" && r.Method != http.MethodPost) {
		signInPage(w, 405, "Use GET to start sign-in; the identity provider posts its response.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	o, err := s.DB.SAML(ctx, tenant, false)
	if err != nil {
		signInPage(w, 404, "SAML sign-on is not enabled for this tenant.")
		return
	}
	sp, err := s.samlProvider(ctx, tenant, o)
	if err != nil {
		signInPage(w, 502, "The identity provider is unusable: "+err.Error()+".")
		return
	}
	sealer, err := s.loginSealer()
	if err != nil {
		signInPage(w, 500, "Sign-in is unavailable.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if action == "login" {
		doc, err := sp.BuildAuthRequestDocumentNoSig()
		if err != nil {
			signInPage(w, 500, "Sign-in is unavailable.")
			return
		}
		relay, _ := json.Marshal(samlRelay{Tenant: tenant, Request: doc.Root().SelectAttrValue("ID", ""), Revision: o.Revision, Expires: time.Now().Add(10 * time.Minute).Unix()})
		sealed, err := sealer.Seal("saml-relay", relay)
		if err != nil {
			signInPage(w, 500, "Sign-in is unavailable.")
			return
		}
		target, err := sp.BuildAuthURLRedirect(sealed, doc)
		if err != nil {
			signInPage(w, 500, "Sign-in is unavailable.")
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		signInPage(w, 400, "The identity provider's response is unreadable.")
		return
	}
	var relay samlRelay
	raw, err := sealer.Open("saml-relay", r.PostForm.Get("RelayState"))
	if err != nil || json.Unmarshal(raw, &relay) != nil || relay.Tenant != tenant || time.Now().Unix() > relay.Expires || relay.Revision != o.Revision {
		signInPage(w, 400, "The sign-in session is invalid or expired. Start again.")
		return
	}
	encrypted, plaintext, err := samlEncryption(r.PostForm.Get("SAMLResponse"))
	switch {
	case err != nil:
		signInPage(w, 403, "The identity provider's response uses an unsupported assertion encryption algorithm.")
		return
	case encrypted && s.SAMLEncryption == nil:
		signInPage(w, 403, "The identity provider encrypted the assertion, but this service has no SAML encryption key configured.")
		return
	case o.RequireEncryptedAssertions && (!encrypted || plaintext):
		signInPage(w, 403, "This tenant accepts only encrypted assertions.")
		return
	}
	info, err := sp.RetrieveAssertionInfo(r.PostForm.Get("SAMLResponse"))
	if err != nil {
		signInPage(w, 403, "The identity provider's response does not verify.")
		return
	}
	if info.WarningInfo == nil || info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience || len(info.Assertions) != 1 {
		signInPage(w, 403, "The assertion is outside its validity window or not for this service.")
		return
	}
	confirmation := info.Assertions[0].Subject.SubjectConfirmation.SubjectConfirmationData
	if confirmation == nil || confirmation.InResponseTo != relay.Request || !s.spendChallenge(ctx, tenant, []byte("saml:"+relay.Request), relay.Expires) {
		signInPage(w, 403, "The assertion does not answer this sign-in, or was already used.")
		return
	}
	actor := info.NameID
	if o.ActorAttribute != "" {
		actor = info.Values.Get(o.ActorAttribute)
	}
	if local, _, ok := strings.Cut(actor, "@"); ok {
		actor = local
	}
	actor = strings.ToLower(actor)
	if !store.Name.MatchString(actor) {
		signInPage(w, 403, "The account's name is not a valid cratectl actor name.")
		return
	}
	ranks := map[string]int{"reader": 1, "writer": 2, "admin": 3}
	role := ""
	if attribute, ok := info.Values[o.GroupsAttribute]; ok {
		for _, v := range attribute.Values {
			group := strings.TrimPrefix(v.Value, "/")
			if mapped := o.RoleMappings[group]; ranks[mapped] > ranks[role] {
				role = mapped
			}
		}
	}
	if role == "" {
		signInPage(w, 403, "The account is in no group mapped to a cratectl role.")
		return
	}
	session, err := s.DB.IssueSAMLSession(ctx, tenant, o.Revision, actor, role, info.NameID)
	if err != nil {
		signInPage(w, 403, "This account may not sign in with that role.")
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, s.url("/console/#"+url.Values{"sso_token": {session.Token}, "tenant": {tenant}}.Encode()), http.StatusSeeOther)
}

func xmlEscape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(b.String(), `"`, "&#34;")
}

// samlManagement serves GET and PUT /api/v1/saml; administrators.
func (s *Server) samlManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "saml" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if i.Role != "admin" {
		respondErr(w, store.ErrDenied)
		return true
	}
	switch r.Method {
	case http.MethodGet:
		o, err := s.DB.SAML(r.Context(), i.Tenant, true)
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, 200, map[string]any{"enabled": false})
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, o)
	case http.MethodPut:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		var o store.SAMLSettings
		if err != nil || !decodeManagement(raw, &o) {
			fail(w, 400, "invalid_saml", "Send idp_metadata_url, groups_attribute, role_mappings, max_session_seconds and enabled; actor_attribute and networks are optional.")
			return true
		}
		if o.RequireEncryptedAssertions && s.SAMLEncryption == nil {
			fail(w, 409, "saml_encryption_unavailable", "Configure cratectld with a SAML encryption key and certificate before requiring encrypted assertions.")
			return true
		}
		err = s.changed(w, r, func(ctx context.Context) error {
			_, err := s.DB.SetSAML(ctx, i, o)
			return err
		})
		if errors.Is(err, store.ErrConflict) {
			fail(w, 400, "invalid_saml", "Use an http(s) metadata URL, 300-43200 max_session_seconds and groups mapped to reader, writer or admin.")
			return true
		}
		if err != nil {
			respondErr(w, err)
		}
	default:
		fail(w, 405, "method_not_allowed", "Read the SAML provider with GET; replace it with PUT.")
	}
	return true
}
