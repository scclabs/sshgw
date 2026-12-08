package proxy

import (
	"slices"

	"golang.org/x/crypto/ssh"
)

// keyExchangeCurve25519LibSSH is unexported in golang.org/x/crypto/ssh;
// declare it explicitly so both ServerConfig and ClientConfig advertise it
// without relying on SetDefaults mutation.
const keyExchangeCurve25519LibSSH = "curve25519-sha256@libssh.org"

var (
	// hardenedKeyExchanges restricts KEX to post-quantum hybrid ML-KEM-768+X25519
	// and Curve25519 (RFC 8731), eliminating legacy MODP DH (DHEat) and NIST curves.
	hardenedKeyExchanges = []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		keyExchangeCurve25519LibSSH,
	}

	// hardenedCiphers restricts SSH transport encryption to AEAD ciphers only.
	hardenedCiphers = []string{
		ssh.CipherChaCha20Poly1305,
		ssh.CipherAES256GCM,
		ssh.CipherAES128GCM,
	}

	// hardenedMACs restricts negotiated MACs to Encrypt-then-MAC SHA-2 only.
	hardenedMACs = []string{
		ssh.HMACSHA256ETM,
		ssh.HMACSHA512ETM,
	}

	// hardenedPublicKeyAuthAlgorithms restricts inbound public-key auth signatures
	// to non-SHA1, non-DSA, non-certificate algorithms matching pkg/sshgateway's
	// admitted public key types.
	hardenedPublicKeyAuthAlgorithms = []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKECDSA256,
	}
)

func applyHardenedServerCrypto(cfg *ssh.ServerConfig) {
	cfg.KeyExchanges = slices.Clone(hardenedKeyExchanges)
	cfg.Ciphers = slices.Clone(hardenedCiphers)
	cfg.MACs = slices.Clone(hardenedMACs)
	cfg.PublicKeyAuthAlgorithms = slices.Clone(hardenedPublicKeyAuthAlgorithms)
}

func applyHardenedClientCrypto(cfg *ssh.ClientConfig) {
	cfg.KeyExchanges = slices.Clone(hardenedKeyExchanges)
	cfg.Ciphers = slices.Clone(hardenedCiphers)
	cfg.MACs = slices.Clone(hardenedMACs)
}

// restrictHostKeySigner constrains RSA gateway host keys to SHA-2 signature
// algorithms so SHA-1 ssh-rsa is never advertised even when extraHostKeySecretName
// supplies an RSA host key.
func restrictHostKeySigner(signer ssh.Signer) ssh.Signer {
	if signer.PublicKey().Type() != ssh.KeyAlgoRSA {
		return signer
	}
	algSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return signer
	}
	restricted, err := ssh.NewSignerWithAlgorithms(algSigner, []string{
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSASHA256,
	})
	if err != nil {
		return signer
	}
	return restricted
}
