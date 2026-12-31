package easynet

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mygo-clash/mygo-clash/internal/coreapi"
)

func TestExternalConfigExpiresWithoutCLI(t *testing.T) {
	for _, scenario := range []string{"confirmed", "unreachable"} {
		t.Run(scenario, func(t *testing.T) {
			home := t.TempDir()
			e := NewExternal(home)
			file := filepath.Join(home, runtimeConfig)
			if err := os.WriteFile(file, []byte("dummy"), 0600); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				go e.poll(ctx, false, func(context.Context) (coreapi.EasyTierStatus, error) {
					if scenario == "confirmed" {
						return coreapi.EasyTierStatus{BackendState: "Running"}, nil
					}
					return coreapi.EasyTierStatus{}, errors.New("CLI unavailable")
				})
				synctest.Wait()
				if scenario == "unreachable" {
					if _, err := os.Stat(file); err != nil {
						t.Fatal("removed before startup grace", err)
					}
					time.Sleep(31 * time.Second)
					synctest.Wait()
				}
				if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("runtime config remained", err)
				}
			})
		})
	}
}
