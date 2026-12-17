package report

import (
	"encoding/json"
	"io"

	"github.com/atg06/nobetci/internal/protocols"
)

func init() { Register("jsonl", JSONL{}) }

// JSONL her bulguyu ayrı bir satırda tek JSON nesnesi olarak yazar (akış/log
// toplayıcıları için). Özet satırı yoktur; bulgu yoksa çıktı boştur. OZ-009
type JSONL struct{}

func (JSONL) Write(w io.Writer, findings []protocols.Result, _ Summary) error {
	enc := json.NewEncoder(w) // Encode her değerden sonra '\n' ekler, girinti yok
	enc.SetEscapeHTML(false)
	for _, f := range PublicFindings(findings) {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return nil
}
