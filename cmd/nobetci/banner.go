package main

import (
	"fmt"
	"io"
)

// banner küçük ve zarif bir başlık; yalnız stderr'e ve terminalde yazılır.
func printBanner(w io.Writer, color bool) {
	const art = `  ┏┓┏━┓┏┓ ┏━╸╺┳╸┏━╸╻
  ┃┃┃ ┃┣┻┓┣╸  ┃ ┃  ┃
  ╹┗┛┗━┛┗━┛┗━╸ ╹ ┗━╸╹`
	line := art
	tag := fmt.Sprintf("  savunma odaklı güvenlik denetimi · v%s", version)
	if color {
		line = "\x1b[36m" + art + "\x1b[0m"
		tag = "\x1b[2m" + tag + "\x1b[0m"
	}
	fmt.Fprintf(w, "%s\n%s\n\n", line, tag)
}
