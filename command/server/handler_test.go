package server

import (
	"bytes"
	"encoding/json"
	"go-certdist/common"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleCertificateRequestAuthorizesFirst(t *testing.T) {
	_, allowedKey := common.NewAgeTestKey(t)
	_, otherKey := common.NewAgeTestKey(t)

	config := common.ServerModeConfig{
		ServerDetails: common.ServerDetailsConfig{CertificateDirectory: []string{t.TempDir()}},
		PublicAgeKeys: []string{allowedKey},
	}
	handler := handleCertificateRequest(config)

	post := func(t *testing.T, req common.CertificateRequest) int {
		t.Helper()
		body, err := json.Marshal(req)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodPost, common.CertificateRequestEndpoint, bytes.NewReader(body)))
		return rec.Code
	}

	t.Run("unauthorized key gets 403, not 404, for an unknown domain", func(t *testing.T) {
		code := post(t, common.CertificateRequest{Domain: "unknown.example", AgePublicKey: otherKey, Expiration: time.Now()})
		assert.Equal(t, http.StatusForbidden, code)
	})

	t.Run("authorized key gets 404 for an unknown domain", func(t *testing.T) {
		code := post(t, common.CertificateRequest{Domain: "unknown.example", AgePublicKey: allowedKey})
		assert.Equal(t, http.StatusNotFound, code)
	})
}
