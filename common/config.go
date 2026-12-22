package common

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
)

// ConfigYAML64EnvVar names the environment variable that can carry a base64 encoded
// config.yaml instead of a config file path (handy for Docker / TrueNAS setups).
const ConfigYAML64EnvVar = "CERTDIST_CONFIG_YAML64"

// readConfigData returns the raw YAML config, either from the file at path or, when path
// is empty, from the base64 encoded CERTDIST_CONFIG_YAML64 environment variable.
// The returned source describes where the config came from, for logging.
func readConfigData(path string) (data []byte, source string, err error) {
	encoded, envSet := os.LookupEnv(ConfigYAML64EnvVar)

	if path != "" {
		if envSet {
			return nil, "", fmt.Errorf("both a config file path (%s) and %s are set, use only one", path, ConfigYAML64EnvVar)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, "", fmt.Errorf("failed to read config file %s: %w", path, err)
		}
		return data, path, nil
	}

	if !envSet {
		return nil, "", fmt.Errorf("no config file path given and %s is not set", ConfigYAML64EnvVar)
	}

	data, err = decodeBase64Config(encoded)
	if err != nil {
		return nil, "", fmt.Errorf("failed to decode %s: %w", ConfigYAML64EnvVar, err)
	}
	return data, ConfigYAML64EnvVar, nil
}

// decodeBase64Config decodes standard base64, tolerating whitespace/line wraps (as produced
// by `base64` without -w0) and missing padding.
func decodeBase64Config(encoded string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, encoded)
	if cleaned == "" {
		return nil, errors.New("value is empty")
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "="))
}

func loadConfig(path string, out any) {
	data, source, err := readConfigData(path)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load config")
	}
	if err := yaml.Unmarshal(data, out); err != nil {
		log.Fatal().Err(err).Str("source", source).Msg("Whoops, something is wrong with your config!")
	}
	log.Info().Str("source", source).Msg("Loaded config")
}

// LoadServerConfig loads the server config from path, or from CERTDIST_CONFIG_YAML64 if path is empty.
func LoadServerConfig(path string) ServerModeConfig {
	var c ServerModeConfig
	loadConfig(path, &c)
	return c
}

// LoadClientConfig loads the client config from path, or from CERTDIST_CONFIG_YAML64 if path is empty.
func LoadClientConfig(path string) ClientModeConfig {
	var c ClientModeConfig
	loadConfig(path, &c)
	return c
}

func WriteDummyServerConfig() {
	dummyConfig := ServerModeConfig{
		ServerDetails: ServerDetailsConfig{
			Port:                 8080,
			ListenAddress:        "127.0.0.1",
			CertificateDirectory: []string{"/path/to/certificates"},
		},
		PublicAgeKeys: []string{"age1publickey"},
	}

	data, err := yaml.Marshal(&dummyConfig)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to marshal server config")
	}

	fmt.Println(string(data))
}

func WriteDummyClientConfig() {
	dummyConfig := ClientModeConfig{
		IntervalHours: 24,
		ConnectionDetails: ClientConnectionConfig{
			Server: "localhost:8080",
		},
		AgeKey: AgeKeyConfig{
			PrivateKey: "age1privatekey",
		},
		Certificate: []CertificateConfig{
			{
				Domain:        "example.com",
				Directory:     "/path/to/output/dir",
				RenewCommands: []string{"echo 'renewing certificate cmd 1'", "echo 'cmd 2'"},
			},
		},
	}

	data, err := yaml.Marshal(&dummyConfig)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to marshal client config")
	}

	fmt.Println(string(data))
}
