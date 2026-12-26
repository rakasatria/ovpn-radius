package portal

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

//go:embed templates/*.tmpl static/*
var portalAssets embed.FS

func parseTemplates() *template.Template {
	funcs := template.FuncMap{
		"fmtBytes": func(b int64) string {
			const (
				kb = 1024
				mb = 1024 * kb
				gb = 1024 * mb
			)
			switch {
			case b >= gb:
				return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
			case b >= mb:
				return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
			case b >= kb:
				return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
			default:
				return fmt.Sprintf("%d B", b)
			}
		},
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtTimePtr": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "-"
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtTimeOr": func(t *time.Time, fallback string) string {
			if t == nil || t.IsZero() {
				return fallback
			}
			return t.UTC().Format("2006-01-02 15:04 UTC")
		},
		"fmtDuration": func(sec int) string {
			if sec <= 0 {
				return "No limit"
			}
			h := sec / 3600
			m := (sec % 3600) / 60
			s := sec % 60
			switch {
			case h > 0 && m > 0:
				return fmt.Sprintf("%dh %dm", h, m)
			case h > 0:
				return fmt.Sprintf("%dh", h)
			case m > 0 && s > 0:
				return fmt.Sprintf("%dm %ds", m, s)
			case m > 0:
				return fmt.Sprintf("%dm", m)
			default:
				return fmt.Sprintf("%ds", s)
			}
		},
		"fmtDuration64": func(sec int64) string {
			if sec <= 0 {
				return "0s"
			}
			h := sec / 3600
			m := (sec % 3600) / 60
			s := sec % 60
			switch {
			case h > 0 && m > 0:
				return fmt.Sprintf("%dh %dm", h, m)
			case h > 0:
				return fmt.Sprintf("%dh", h)
			case m > 0:
				return fmt.Sprintf("%dm %ds", m, s)
			default:
				return fmt.Sprintf("%ds", s)
			}
		},
		"eqFold": func(a, b string) bool {
			return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
		},
		"fieldErr": func(m map[string]string, k string) string {
			if m == nil {
				return ""
			}
			return m[k]
		},
		// UTF-8 rune-safe truncation (never splits multi-byte runes)
		"shortID": func(s string, n int) string {
			runes := []rune(s)
			if len(runes) <= n {
				return s
			}
			return string(runes[:n]) + "…"
		},
		"isPQC": func(alg string) bool {
			u := strings.ToUpper(alg)
			return strings.HasPrefix(u, "ML-DSA") || strings.HasPrefix(u, "SLH-DSA") || strings.HasPrefix(u, "ML-KEM")
		},
		"join": strings.Join,
		"initials": func(s string) string {
			s = strings.TrimSpace(s)
			if s == "" {
				return "U"
			}
			r := []rune(strings.ToUpper(s))
			if len(r) >= 2 {
				return string(r[:2])
			}
			return string(r[:1])
		},
		"add64": func(a, b int64) int64 {
			return a + b
		},
		// Safe JSON serialization for hx-vals attributes (auto-escaped by html/template)
		"toJSON": func(pairs ...any) string {
			m := make(map[string]any, len(pairs)/2)
			for i := 0; i+1 < len(pairs); i += 2 {
				if k, ok := pairs[i].(string); ok {
					m[k] = pairs[i+1]
				}
			}
			b, _ := json.Marshal(m)
			return string(b)
		},
	}

	return template.Must(template.New("").Funcs(funcs).ParseFS(portalAssets, "templates/*.tmpl"))
}

func staticFileHandler() http.Handler {
	sub, err := fs.Sub(portalAssets, "static")
	if err != nil {
		panic(err)
	}
	fsHandler := http.StripPrefix("/static/", http.FileServer(http.FS(sub)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fsHandler.ServeHTTP(w, r)
	})
}
