// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"errors"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/store"
)

// RubyGems signatures (ADR 0218). A RubyGems repository's signature policy
// names the roots gem signatures must chain to. A gem published to a hosted
// repository, or first cached by a proxy, that carries signatures must verify
// under them, as gem install -P HighSecurity would; an unsigned gem is
// refused when the policy requires signatures. The verified signatures are
// recorded with the gem, and every read verifies them again under the
// current roots. Without a policy, gems are stored as before, their
// signatures kept in the archive and not verified.

var (
	// errRubyGemsSignatureRequired refuses an unsigned gem where signatures
	// are required.
	errRubyGemsSignatureRequired = errors.New("rubygems signature required")
	// errRubyGemsSignatureInvalid refuses a gem whose signatures do not
	// verify under the repository's roots.
	errRubyGemsSignatureInvalid = errors.New("rubygems signature invalid")
	// errRubyGemsSignaturePolicy withholds a stored gem the holding
	// repository's current signature policy does not admit.
	errRubyGemsSignaturePolicy = errors.New("rubygems gem not admitted by the signature policy")
)

// rubyGemsSignature applies a repository's signature policy to a gem being
// published or cached, returning the record to keep with it.
func rubyGemsSignature(repo store.Repository, signed rubygem.Signed, now time.Time) (*store.RubyGemSignature, error) {
	policy := repo.Settings.SignaturePolicy
	if policy == nil || len(policy.RubyGemsCertificates) == 0 {
		return nil, nil
	}
	if !signed.IsSigned() {
		if policy.RequireSigned {
			return nil, errRubyGemsSignatureRequired
		}
		return nil, nil
	}
	signer, err := crypt.VerifyGemSignatures(signed.CertChain, signed.Digests, signed.Signatures, policy.RubyGemsCertificates, now)
	if err != nil {
		return nil, errRubyGemsSignatureInvalid
	}
	return store.NewRubyGemSignature(signed, signer, now), nil
}

// admitRubyGem applies the holding repository's current signature policy to
// a stored gem being read.
func admitRubyGem(holder store.Repository, gem store.RubyGem) error {
	if !store.RubyGemSignatureAdmitted(holder.Settings.SignaturePolicy, gem) {
		return errRubyGemsSignaturePolicy
	}
	return nil
}
