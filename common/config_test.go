package common

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const sampleYAML = "interval_hours: 24\nconnection:\n  server: \"https://example.com\"\n"

func TestReadConfigData_FromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(sampleYAML), 0o600))

	data, source, err := readConfigData(path)
	require.NoError(t, err)
	require.Equal(t, sampleYAML, string(data))
	require.Equal(t, path, source)
}

func TestReadConfigData_FromEnv(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(sampleYAML))
	cases := map[string]string{
		"padded":        encoded,
		"unpadded":      base64.RawStdEncoding.EncodeToString([]byte(sampleYAML)),
		"line wrapped":  encoded[:10] + "\n" + encoded[10:20] + "\r\n" + encoded[20:] + "\n",
		"outer spacing": "  " + encoded + "  ",
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(ConfigYAML64EnvVar, value)
			data, source, err := readConfigData("")
			require.NoError(t, err)
			require.Equal(t, sampleYAML, string(data))
			require.Equal(t, ConfigYAML64EnvVar, source)
		})
	}
}

func TestReadConfigData_Errors(t *testing.T) {
	t.Run("nothing given", func(t *testing.T) {
		os.Unsetenv(ConfigYAML64EnvVar)
		_, _, err := readConfigData("")
		require.ErrorContains(t, err, ConfigYAML64EnvVar)
	})
	t.Run("both given", func(t *testing.T) {
		t.Setenv(ConfigYAML64EnvVar, base64.StdEncoding.EncodeToString([]byte(sampleYAML)))
		_, _, err := readConfigData("/some/path.yaml")
		require.ErrorContains(t, err, "use only one")
	})
	t.Run("empty env", func(t *testing.T) {
		t.Setenv(ConfigYAML64EnvVar, "  \n")
		_, _, err := readConfigData("")
		require.ErrorContains(t, err, "empty")
	})
	t.Run("invalid base64", func(t *testing.T) {
		t.Setenv(ConfigYAML64EnvVar, "not*base64!")
		_, _, err := readConfigData("")
		require.Error(t, err)
	})
}

func TestLoadClientConfig_FromEnv(t *testing.T) {
	t.Setenv(ConfigYAML64EnvVar, base64.StdEncoding.EncodeToString([]byte(sampleYAML)))
	c := LoadClientConfig("")
	require.Equal(t, 24, c.IntervalHours)
	require.Equal(t, "https://example.com", c.ConnectionDetails.Server)
}
