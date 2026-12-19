package client

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type zipEntry struct {
	name    string
	content string
	mode    os.FileMode // 0 means "not set"
}

func buildZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write([]byte(e.content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestUnzip(t *testing.T) {
	t.Run("extracts plain files with 0600 permissions", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "certs")
		data := buildZip(t,
			zipEntry{name: "cert.pem", content: "cert"},
			zipEntry{name: "privkey.pem", content: "key", mode: 0777},
		)

		require.NoError(t, unzip(data, dest))

		for name, want := range map[string]string{"cert.pem": "cert", "privkey.pem": "key"} {
			path := filepath.Join(dest, name)
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, want, string(got))

			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm(), "mode of %s", name)
		}
	})

	maliciousNames := []string{
		"../escape.pem",
		"../../etc/cron.d/evil",
		"/etc/passwd",
		"sub/dir/cert.pem",
		`..\escape.pem`,
		"..",
		"",
	}
	for _, name := range maliciousNames {
		t.Run("rejects entry name "+name, func(t *testing.T) {
			root := t.TempDir()
			dest := filepath.Join(root, "a", "b", "certs")
			// A valid entry first: it must not be written either, the archive is rejected as a whole.
			data := buildZip(t,
				zipEntry{name: "cert.pem", content: "cert"},
				zipEntry{name: name, content: "pwned"},
			)

			err := unzip(data, dest)
			require.Error(t, err)

			_, statErr := os.Stat(dest)
			assert.True(t, os.IsNotExist(statErr), "nothing should be written for a rejected archive")
			assertNoFileContaining(t, root, "pwned")
		})
	}

	t.Run("rejects symlink entries", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "certs")
		data := buildZip(t, zipEntry{name: "cert.pem", content: "/etc/shadow", mode: os.ModeSymlink | 0777})

		require.Error(t, unzip(data, dest))
		_, statErr := os.Stat(dest)
		assert.True(t, os.IsNotExist(statErr))
	})
}

func assertNoFileContaining(t *testing.T, root, needle string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.NotContains(t, string(data), needle, "unexpected file %s", path)
		return nil
	}))
}
