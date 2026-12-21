package controlplane

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
)

func TestDebugServer_LegacyDataBrokerDisabled_Returns501(t *testing.T) {
	opts := config.NewDefaultOptions()
	opts.DataBroker.StorageType = config.StorageNoneName
	opts.StateStorageDSN = "file://" + t.TempDir()
	opts.RuntimeFlags = config.RuntimeFlags{config.RuntimeFlagDebugAdminEndpoints: true}

	srv := newDebugServer(config.New(opts), nil)

	for _, path := range []string{"/databroker/", "/options/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		srv.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNotImplemented, rec.Code, "path=%s", path)
		require.Contains(t, rec.Body.String(), "pomerium inspect -o json")
	}
}
