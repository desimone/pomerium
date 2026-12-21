//go:build statecas_faults

package statecas

import (
	"errors"
	"os"
)

func sqliteInjectedOutage() error {
	if p := os.Getenv("POMERIUM_TEST_SQLITE_OUTAGE_FILE"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return errors.New("statecas: injected sqlite outage")
		}
	}
	return nil
}
