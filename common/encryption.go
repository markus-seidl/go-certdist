package common

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
)

func ParseRecipient(recipient string) (age.Recipient, error) {
	hrec, herr := age.ParseHybridRecipient(recipient)
	if herr == nil {
		return hrec, herr
	}

	xrec, xerr := age.ParseX25519Recipient(recipient)
	if xerr == nil {
		return xrec, xerr
	}
	return nil, fmt.Errorf("%s is not a hybrid recipient: %s / %s", recipient, herr, xerr)
}

func ParseIdentity(identity string) (age.Identity, error) {
	hid, herr := age.ParseHybridIdentity(identity)
	if herr == nil {
		return hid, nil
	}

	xid, xerr := age.ParseX25519Identity(identity)
	if xerr == nil {
		return xid, nil
	}

	return nil, fmt.Errorf("%s is not a hybrid identity: %s / %s", identity, herr, xerr)
}

func ConvertIdentityToRecipient(identity string) (string, error) {
	hid, herr := age.ParseHybridIdentity(identity)
	if herr == nil {
		return hid.Recipient().String(), nil
	}

	xid, xerr := age.ParseX25519Identity(identity)
	if xerr == nil {
		return xid.Recipient().String(), nil
	}

	return "", fmt.Errorf("%s is not a hybrid identity: %s / %s", identity, herr, xerr)
}

// EncryptAndZipCertificates takes a list of certificate info, zips the corresponding files,
// and encrypts the zip archive using the provided age public key.
//
// The zip archive is streamed directly into the age encryption writer, so the
// plaintext archive is never held in memory as a whole. Both writers are closed
// on every path, including error paths.
func EncryptAndZipCertificates(certificates []*CertificateInfo, publicKey string) ([]byte, error) {
	// Parse the key first so we fail fast before touching any files.
	recipient, err := ParseRecipient(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse age public key: %w", err)
	}

	encryptedBuf := new(bytes.Buffer)
	ageWriter, err := age.Encrypt(encryptedBuf, recipient)
	if err != nil {
		return nil, fmt.Errorf("failed to create encryption writer: %w", err)
	}
	zipWriter := zip.NewWriter(ageWriter)

	for _, certInfo := range certificates {
		if err := addFileToZip(zipWriter, certInfo.FilePath); err != nil {
			// The output is discarded, so close errors here are secondary to err.
			_ = zipWriter.Close()
			_ = ageWriter.Close()
			return nil, err
		}
	}

	// Order matters: the zip writer flushes its central directory into the
	// age writer, which must then be closed to write the final encrypted chunk.
	if err := zipWriter.Close(); err != nil {
		_ = ageWriter.Close()
		return nil, fmt.Errorf("failed to close zip writer: %w", err)
	}
	if err := ageWriter.Close(); err != nil {
		return nil, fmt.Errorf("failed to close encryption writer: %w", err)
	}

	return encryptedBuf.Bytes(), nil
}

// addFileToZip copies the file at path into a new entry of zw named after the
// file's base name.
func addFileToZip(zw *zip.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open file %s: %w", path, err)
	}
	defer f.Close()

	entry, err := zw.Create(filepath.Base(path))
	if err != nil {
		return fmt.Errorf("failed to create zip entry for %s: %w", path, err)
	}

	if _, err := io.Copy(entry, f); err != nil {
		return fmt.Errorf("failed to write file content to zip for %s: %w", path, err)
	}
	return nil
}

// GenerateAndPrintKeyPair creates a new X25519 key pair and prints the private and public keys.
func GenerateAndPrintKeyPair() error {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		return fmt.Errorf("failed to generate identity: %w", err)
	}

	privateKey := identity.String()
	publicKey := identity.Recipient().String()

	fmt.Printf("# Randomly generated age key pair, can also be generated with 'age-keygen'\n")
	fmt.Printf("AGE_PRIVATE_KEY=%s\n", privateKey)
	fmt.Printf("AGE_PUBLIC_KEY=%s\n", publicKey)

	return nil
}
