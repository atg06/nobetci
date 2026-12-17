// Package testfix builds fake-credential fixtures at test time, so that no
// string shaped like a real provider token is stored in the repository.
// Every value is invented and invalid; pieces are concatenated on purpose.
package testfix

import (
	"io/fs"
	"os"
	"path/filepath"
)

// ProdEnv returns the content of srv/app/config/prod.env for the "bad" fixture.
func ProdEnv() string {
	return "# FAKE test fixture: invented credentials, none of them are valid\n" +
		"AWS_ACCESS_KEY_ID=AK" + "IAQ4ZXLM7P2WNB5TRK\n" +
		"AWS_SECRET_ACCESS_KEY=\"q8Zr1vXk3LmN7pTw9YbD2cFh5JsU4aEg6HoQ0iVn\"\n" +
		"GITHUB_TOKEN=gh" + "p_Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb\n" +
		"GITLAB_TOKEN=gl" + "pat-Zx8Qw2Er4Ty6Ui1Op3As\n" +
		"SLACK_BOT_TOKEN=xo" + "xb-8843920174-2938475610293-ZkQw8Er4Ty6Ui1Op3AsDf7G\n" +
		"SLACK_WEBHOOK=https://hooks." + "slack.com/services/T0A1B2C3D/B0E4F5G6H/Zx8Qw2Er4Ty6Ui1Op3As5Df7\n" +
		"STRIPE_KEY=sk" + "_live_Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh\n" +
		"GOOGLE_API_KEY=AI" + "zaSyZx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzX\n" +
		"NPM_TOKEN=np" + "m_Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb\n" +
		"SENDGRID=S" + "G.Zx8Qw2Er4Ty6Ui1Op3As5D.Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb4Nm7Qw2\n" +
		"session_jwt=ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "ey" + "JzdWIiOiJmYWtlLXVzZXIiLCJyb2xlIjoidGVzdCJ9.c2lnbmF0dXJlLWZha2UtMTIzNDU2\n" +
		"api_key = \"Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0Lz\"\n" +
		"db_password: \"Sup3rS3cret-Pass!\"\n" +
		"DATABASE_URL=postgres://appuser:fakePassw0rd@db.invalid:5432/app\n" +
		"AZURE_CONN=DefaultEndpointsProtocol=https;AccountName=fake;Account" + "Key=Zx8Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb4Nm7Qw2Er4Ty6Ui1Op3As5Df7Gh9Jk0LzXcVb4Nm7Qw2Er4Ty6==;EndpointSuffix=core.windows.net\n"
}

// DeployKey returns the content of srv/app/keys/deploy_key for the "bad" fixture.
func DeployKey() string {
	return "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" +
		"FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n" +
		"-----END OPENSSH " + "PRIVATE KEY-----\n"
}

// Materialize copies the fixture tree src into dst and writes the generated
// fake-credential files into it.
func Materialize(src, dst string) error {
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		return err
	}
	gen := map[string]string{
		"srv/app/config/prod.env": ProdEnv(),
		"srv/app/keys/deploy_key": DeployKey(),
	}
	for rel, body := range gen {
		f := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}
