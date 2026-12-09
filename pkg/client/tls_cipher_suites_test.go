package client

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetTLSCipherSuites(t *testing.T) {
	testResp := TLSCipherSuitesResponse{
		TLSCipherSuite: map[string]TLSCipherSuite{
			"suite1": {},
			"suite2": {},
		},
		TLSSuiteName: "default",
	}

	tests := map[string]struct {
		handler http.HandlerFunc
		wantErr bool
	}{
		"success": {
			handler: jsonHandler(http.StatusOK, testResp),
		},
		"api_error": {
			handler: errorJSONHandler(http.StatusInternalServerError, "error"),
			wantErr: true,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ec := newTestClient(t, tt.handler)

			resp, err := GetTLSCipherSuites(context.Background(), ec, "test-app-uuid")
			if requireErrIs(t, err, tt.wantErr, nil) {
				return
			}
			assert.Equal(t, "default", resp.TLSSuiteName)
			assert.Len(t, resp.TLSCipherSuite, 2)
		})
	}
}

func TestGetTLSCipherSuites_SendsContractID(t *testing.T) {
	var capturedQuery string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		jsonHandler(http.StatusOK, TLSCipherSuitesResponse{TLSSuiteName: "default"})(w, r)
	})
	ec := newTestClient(t, handler)

	_, err := GetTLSCipherSuites(context.Background(), ec, "test-app-uuid")
	require.NoError(t, err)
	gotQuery, err := url.ParseQuery(capturedQuery)
	require.NoError(t, err)
	assert.Equal(t, url.Values{"contractId": {"test-contract"}}, gotQuery)
}
