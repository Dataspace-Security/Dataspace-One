package reportpack

// SignFile signs a file produced outside the pack generator -- a Reports
// (PRD 19) export kept for a schedule or a share link -- with the same
// deployment key and in the same way as a pack (G-83), so one public key
// from /report-packs/signing-key verifies both. sig is nil and keyID empty
// when no signer is wired, the same fail-soft as an unsigned pack.
func (s *Service) SignFile(payload []byte) (sig []byte, keyID string, err error) {
	if s == nil || s.signer == nil {
		return nil, "", nil
	}
	sig, err = s.signer.Sign(payload)
	if err != nil {
		return nil, "", err
	}
	return sig, s.signer.KeyID(), nil
}
