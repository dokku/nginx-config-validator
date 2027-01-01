package presets_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dokku/nginx-config-validator/presets"
	"github.com/dokku/nginx-config-validator/validator"
)

func TestStandardAndStrictAllowStockConfigs(t *testing.T) {
	for _, distro := range []string{"ubuntu", "official", "rhel"} {
		for _, name := range []string{"standard", "strict"} {
			t.Run(distro+" "+name, func(t *testing.T) {
				p, _ := presets.Named(name)
				in := validator.Input{FS: os.DirFS(filepath.Join("testdata", "stock", distro)), Entry: "/etc/nginx/nginx.conf", Context: "main", ConfRoot: "/etc/nginx"}
				report, err := validator.Check(context.Background(), in, p)
				if err != nil {
					t.Fatal(err)
				}
				if !report.Allowed {
					t.Errorf("the stock %s nginx.conf should be allowed: %+v", distro, report.Findings)
				}
			})
		}
	}
}
