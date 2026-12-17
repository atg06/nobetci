package main

// Tüm protokol paketleri burada tek yerden kaydedilir (blank import).
// Faz 2 ajanları bu dosyaya dokunmaz.
import (
	_ "github.com/atg06/nobetci/internal/protocols/deps"
	_ "github.com/atg06/nobetci/internal/protocols/file"
	_ "github.com/atg06/nobetci/internal/protocols/http"
	_ "github.com/atg06/nobetci/internal/protocols/iac"
	_ "github.com/atg06/nobetci/internal/protocols/secrets"
	_ "github.com/atg06/nobetci/internal/protocols/tls"
	_ "github.com/atg06/nobetci/internal/protocols/winreg"
)
