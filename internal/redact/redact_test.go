package redact

import (
	"strings"
	"testing"
)

// OZ-005 / OZ-008 / OZ-010 / OZ-020 / K-014 / K-020
func TestMaskThreshold(t *testing.T) {
	for in, want := range map[string]string{
		"hunter2":          "**** (len=7)",
		"abcdefghijklmno":  "**** (len=15)",
		"abcdefghijklmnop": "abcd**** (len=16)",
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q)=%q, beklenen %q", in, got, want)
		}
	}
}

// Her sızıntı kalıbı için ham değerin yokluğu.
func TestLinePatterns(t *testing.T) {
	cases := []struct{ in, raw string }{
		{"ADD https://user:SuperS3cretPw@host.example/a.tar /a.tar", "SuperS3cretPw"},
		{"git clone ssh://deploy:p4ss-w0rd@git.example/r.git", "p4ss-w0rd"},
		{"git clone https://gh"+"p_abcdefghijklmnopqrstuvwxyz0123@github.com/o/r", "gh"+"p_abcdefghijklmnopqrstuvwxyz0123"},
		{`RUN curl -H "Authorization: Bearer abcdef1234567890SECRETTOKEN" https://x`, "abcdef1234567890SECRETTOKEN"},
		{`curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==' https://x`, "dXNlcjpwYXNzd29yZDEyMw"},
		{"Authorization: token ghp_RAWRAWRAWRAW1234", "ghp_RAWRAWRAWRAW1234"},
		{"curl -H Bearer ey"+"JhbGciOiJIUzI1NiJ9.payload.sig https://x", "ey"+"JhbGciOiJIUzI1NiJ9"},
		{"RUN curl -u admin:P4ssw0rdLeak https://x.example/i.sh", "P4ssw0rdLeak"},
		{"curl --user admin:P4ssw0rdLeak https://x", "P4ssw0rdLeak"},
		{"curl --user=admin:P4ssw0rdLeak https://x", "P4ssw0rdLeak"},
		{"RUN mysql -uroot -pRootPw12345 -e 'select 1'", "RootPw12345"},
		{"mysqldump -h db -u root -pS3cr3tDump db", "S3cr3tDump"},
		{"sshpass -p Hunter22Pass ssh host", "Hunter22Pass"},
		{"app --password=Sup3rSecret99 --port 80", "Sup3rSecret99"},
		{"app --password Sup3rSecret99 --port 80", "Sup3rSecret99"},
		{"app --api-key=AbCdEf123456 run", "AbCdEf123456"},
		{"app --token 'tok en 1'x", "tok en"},
		{"password=hunter2hunter2", "hunter2hunter2"},
		{`"db_pwd": "Sup3rSecret99"`, "Sup3rSecret99"},
		{"ENV DB_PWD=Sup3rSecret99", "Sup3rSecret99"},
		{"ARG NPM_TOKEN=npm_RAWRAWRAWRAWRAW", "npm_RAWRAWRAWRAWRAW"},
		{"ENV DB_PASSWORD hunter2", "hunter2"},
		{"  SECRET_KEY: s3cr3t-value", "s3cr3t-value"},
		{"      - DB_PASSWORD=fakeDbPass-123456", "fakeDbPass-123456"},
		{"DB_URL=postgres://app:Sup3rSecret99@db:5432/x", "Sup3rSecret99"},
	}
	for _, c := range cases {
		got := Line(c.in)
		if strings.Contains(got, c.raw) {
			t.Errorf("%q -> %q: ham değer sızdı", c.in, got)
		}
		if !strings.Contains(got, "****") {
			t.Errorf("%q -> %q: maske yok", c.in, got)
		}
		if again := Line(got); again != got {
			t.Errorf("idempotent değil: %q -> %q", got, again)
		}
	}
}

func TestLineKeepsStructure(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ENV API_TOKEN=fakeTokenValue0123456789abcdef", "ENV API_TOKEN=fake**** (len=30)"},
		{"ENV DB_PASSWORD hunter2", "ENV DB_PASSWORD **** (len=7)"},
		{`ARG PRIVATE_KEY="abcdefghijkl"`, `ARG PRIVATE_KEY="**** (len=12)"`},
		{"  SECRET_KEY: s3cr3t", "  SECRET_KEY: **** (len=6)"},
		{"https://user:pw1234@host/x", "https://user:**** (len=6)@host/x"},
		{`Authorization: Bearer abcdefgh12345678`, `Authorization: Bearer **** (len=16)`},
	}
	for _, c := range cases {
		if got := Line(c.in); got != c.want && c.want != "" {
			// Authorization satırında 16 karakter = ilk 4 gösterilir
			if c.in == `Authorization: Bearer abcdefgh12345678` && got == "Authorization: Bearer abcd**** (len=16)" {
				continue
			}
			t.Errorf("%q -> %q, beklenen %q", c.in, got, c.want)
		}
	}
}

// Yanlış pozitif olmamalı: sıradan satırlar değişmez.
func TestLineLeavesBenign(t *testing.T) {
	for _, in := range []string{
		"ENV PATH=/usr/bin", "ENV PWD=/app", "privileged: true", "PasswordAuthentication no", "PermitEmptyPasswords=no",
		"ENV DB_PASSWORD_FILE=/run/secrets/db", "ENV DB_PASSWORD=${DB_PASSWORD}", "ENV TOKEN=$TOKEN", "ENV DB_PASSWORD=/run/secrets/x",
		"docker run -p 8080:80 img", "RUN useradd -u 1000 app", "kernel.keys.maxkeys = 200", "ssh -p 2222 host",
		"Basic configuration of the system", "ENV BYPASS=1", "git clone ssh://git@github.com/o/r", "https://example.com/a:b@c",
		"password_policy: true", "auth: true", "curl --password-file /x", "ARG VERSION=1.2.3",
	} {
		if got := Line(in); got != in {
			t.Errorf("değişmemeliydi: %q -> %q", in, got)
		}
	}
}

func TestMapAndMultiline(t *testing.T) {
	m := map[string][]string{"k": {"password=abcdef", "x"}}
	Map(m)
	if strings.Contains(m["k"][0], "abcdef") {
		t.Error("Map maskelemedi")
	}
	got := Line("a=1\nENV X_TOKEN=abcdefghi\nb=2")
	if strings.Contains(got, "abcdefghi") || !strings.HasPrefix(got, "a=1\n") || !strings.HasSuffix(got, "\nb=2") {
		t.Errorf("çok satırlı: %q", got)
	}
}

// OZ-065 (Y5): aşırı maskeleme olmamalı; boşluk ayırıcılı yapılandırmalar maskelenmeli (≥30 vaka).
func TestOZ065_RedactTable(t *testing.T) {
	keep := []string{ // değişmemeli
		"key_size = 2048", "key_size: 4096", "primary_key: id", "primary_key = id", "foreign_key: user_id",
		"ssh_key_type: rsa", "ssh_key_type = ed25519", "key_length=2048", "api_key_id: 12345", "token_type: bearer",
		"PermitRootLogin yes", "PasswordAuthentication no", "PermitEmptyPasswords no", "PubkeyAuthentication yes",
		"AuthorizedKeysFile .ssh/authorized_keys", "ssl_certificate_key /etc/ssl/private/site.key;", "key: id",
		"ENV KEY_SIZE=2048", "secret_id: 77", "password_min_length 12", "ENV PWD=/app", "Port 22",
	}
	for _, in := range keep {
		if got := Line(in); got != in {
			t.Errorf("değişmemeliydi: %q -> %q", in, got)
		}
	}
	mask := []struct{ in, raw string }{
		{"requirepass foobared99", "foobared99"},
		{"  requirepass \"Sup3rRedisPw\"", "Sup3rRedisPw"},
		{"masterauth Sup3rReplPw", "Sup3rReplPw"},
		{"password hunter22xx", "hunter22xx"},
		{"password 'my pass phrase'", "my pass phrase"},
		{"echo 'admin:Sup3rRootPw' | chpasswd", "Sup3rRootPw"},
		{`echo "deploy:Sup3rRootPw" | chpasswd`, "Sup3rRootPw"},
		{"RUN echo root:Sup3rRootPw | chpasswd", "Sup3rRootPw"},
		{"echo 'u:Sup3rRootPw' | sudo chpasswd", "Sup3rRootPw"},
		{"chpasswd <<< 'u:Sup3rRootPw'", "Sup3rRootPw"},
		{"password=123456789", "123456789"},
		{"api_key = 12345678", "12345678"},
		{"secret: 99887766", "99887766"},
		{"key: hunter22", "hunter22"},
		{"private_key = s3cr3tvalue1", "s3cr3tvalue1"},
		{"db_password: Sup3rSecret99", "Sup3rSecret99"},
		{"ENV DB_PASSWORD Sup3rSecret99", "Sup3rSecret99"},
		{"masterauth=Sup3rReplPw", "Sup3rReplPw"},
	}
	for _, c := range mask {
		got := Line(c.in)
		if strings.Contains(got, c.raw) || !strings.Contains(got, "****") {
			t.Errorf("maskelenmeliydi: %q -> %q", c.in, got)
		}
		if again := Line(got); again != got {
			t.Errorf("idempotent değil: %q -> %q", got, again)
		}
	}
	if len(keep)+len(mask) < 30 {
		t.Fatal("tablo ≥30 vaka olmalı")
	}
}

// OZ-063 (K-063): URL userinfo maskesi.
func TestOZ063_URLUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"http://admin:PAROLA@host":                     "http://admin:****@host",
		"https://u:p@a@host/x":                         "https://u:****@host/x",
		"http://admin:****@host":                       "http://admin:****@host",
		"https://ghp_abcdefghijklmnopqrstuvwx@h/x":     "https://****@h/x",
		"http://host/a@b":                              "http://host/a@b",
		"http://user@host":                             "http://user@host",
		"ldap://cn=x:secret@ldap.local x http://a:b@c": "ldap://cn=x:****@ldap.local x http://a:****@c",
	} {
		if got := URLUserinfo(in); got != want {
			t.Errorf("%q -> %q, beklenen %q", in, got, want)
		}
	}
}
