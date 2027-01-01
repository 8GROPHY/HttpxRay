package input

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
)

var errNotRecord = errors.New("no usable URL or host")

// wire mirrors the fields of httpx's JSON output that HTTPXRay uses. Decoding
// into it is the fast path; anything that does not fit its types goes through
// fromMap, which copes with older and hand-edited files.
type wire struct {
	URL           string   `json:"url"`
	FinalURL      string   `json:"final_url"`
	Input         string   `json:"input"`
	Scheme        string   `json:"scheme"`
	Host          string   `json:"host"`
	Port          string   `json:"port"`
	Path          string   `json:"path"`
	Method        string   `json:"method"`
	Title         string   `json:"title"`
	WebServer     string   `json:"webserver"`
	ContentType   string   `json:"content_type"`
	Location      string   `json:"location"`
	HostIP        string   `json:"host_ip"`
	CDNName       string   `json:"cdn_name"`
	CDNType       string   `json:"cdn_type"`
	Generator     string   `json:"generator"`
	Error         string   `json:"error"`
	Favicon       string   `json:"favicon"`
	JARM          string   `json:"jarm_hash"`
	Timestamp     string   `json:"timestamp"`
	Body          string   `json:"body"`
	BodyPreview   string   `json:"body_preview"`
	RawHeader     string   `json:"raw_header"`
	StatusCode    int      `json:"status_code"`
	ContentLength int      `json:"content_length"`
	Words         int      `json:"words"`
	Lines         int      `json:"lines"`
	Failed        bool     `json:"failed"`
	A             []string `json:"a"`
	CNAME         []string `json:"cname"`
	Tech          []string `json:"tech"`
	ChainStatus   []int    `json:"chain_status_codes"`
	BodyFQDN      []string `json:"body_fqdn"`
	BodyDomains   []string `json:"body_domains"`
	ExtractRegex  []string `json:"extract_regex"`

	Header map[string]any `json:"header"`
	CPE    []struct {
		CPE string `json:"cpe"`
	} `json:"cpe"`
	WordPress *struct {
		Plugins []string `json:"plugins"`
		Themes  []string `json:"themes"`
	} `json:"wordpress"`
	ASN map[string]any `json:"asn"`
	TLS map[string]any `json:"tls"`

	// Kebab-case names mark output from old httpx releases.
	LegacyStatus *json.RawMessage `json:"status-code"`
	LegacyLength *json.RawMessage `json:"content-length"`
	LegacyTech   *json.RawMessage `json:"technologies"`
}

// Quality of a source format, used to pick the best of duplicate records.
const (
	qualityURL  = 1
	qualityText = 2
	qualityCSV  = 3
	qualityJSON = 4
)

// decodeJSON parses one httpx JSON object.
func decodeJSON(line []byte) (*model.Record, error) {
	var w wire
	err := json.Unmarshal(line, &w)
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) || (err == nil && (w.LegacyStatus != nil || w.LegacyLength != nil || w.LegacyTech != nil)) {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, err
		}
		r := fromMap(m)
		r.Quality = qualityJSON
		if !finish(r) {
			return nil, errNotRecord
		}
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	r := &model.Record{
		URL: w.URL, FinalURL: w.FinalURL, Input: w.Input, Scheme: w.Scheme, Host: w.Host,
		Port: w.Port, Path: w.Path, Method: w.Method, Title: w.Title, WebServer: w.WebServer,
		ContentType: w.ContentType, Location: w.Location, HostIP: w.HostIP, CDNName: w.CDNName,
		CDNType: w.CDNType, Generator: w.Generator, Error: w.Error, Favicon: w.Favicon,
		JARM: w.JARM, Timestamp: w.Timestamp, Body: w.Body, StatusCode: w.StatusCode,
		ContentLength: w.ContentLength, Words: w.Words, Lines: w.Lines, Failed: w.Failed,
		A: w.A, CNAME: w.CNAME, Tech: w.Tech, ChainStatus: w.ChainStatus,
		BodyDomains: append(w.BodyFQDN, w.BodyDomains...), Extracts: w.ExtractRegex,
		Quality: qualityJSON,
	}
	if r.Body == "" {
		r.Body = w.BodyPreview
	}
	for _, c := range w.CPE {
		r.CPE = append(r.CPE, c.CPE)
	}
	if w.WordPress != nil {
		r.WPPlugins, r.WPThemes = w.WordPress.Plugins, w.WordPress.Themes
	}
	setHeaders(r, w.Header, w.RawHeader)
	setASN(r, w.ASN)
	setTLS(r, w.TLS)
	if !finish(r) {
		return nil, errNotRecord
	}
	return r, nil
}

// fromMap builds a record from loosely typed fields. Keys may use either
// naming style; values may be strings, numbers, booleans or lists.
func fromMap(raw map[string]any) *model.Record {
	m := make(map[string]any, len(raw))
	for k, v := range raw {
		m[strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_")] = v
	}
	pick := func(names ...string) any {
		for _, n := range names {
			if v, ok := m[n]; ok && v != nil && v != "" {
				return v
			}
		}
		return nil
	}
	str := func(n ...string) string { return toString(pick(n...)) }
	num := func(n ...string) int { return toInt(pick(n...)) }
	list := func(n ...string) []string { return toList(pick(n...)) }

	r := &model.Record{
		URL: str("url"), FinalURL: str("final_url"), Input: str("input"), Scheme: str("scheme"),
		Host: str("host"), Port: str("port"), Path: str("path"), Method: str("method"),
		Title: str("title"), WebServer: str("webserver", "web_server", "server"),
		ContentType: str("content_type"), Location: str("location"), HostIP: str("host_ip", "ip"),
		CDNName: str("cdn_name"), CDNType: str("cdn_type"), Generator: str("generator"),
		Error: str("error"), Favicon: str("favicon", "favicon_mmh3"), JARM: str("jarm_hash", "jarm"),
		Timestamp: str("timestamp"), Body: str("body", "response_body", "body_preview"),
		StatusCode: num("status_code"), ContentLength: num("content_length"),
		Words: num("words"), Lines: num("lines"), Failed: toBool(pick("failed")),
		A: list("a"), CNAME: list("cname", "cnames"), Tech: list("tech", "technologies"),
		BodyDomains: append(list("body_fqdn"), list("body_domains")...), Extracts: list("extract_regex"),
	}
	for _, s := range list("chain_status_codes") {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			r.ChainStatus = append(r.ChainStatus, n)
		}
	}
	// Old releases put the resolved address in "host".
	if r.HostIP == "" && r.URL != "" && isIP(r.Host) {
		r.HostIP, r.Host = r.Host, ""
	}
	switch v := decodeEmbedded(pick("cpe")).(type) {
	case []any:
		for _, e := range v {
			if em, ok := e.(map[string]any); ok {
				r.CPE = append(r.CPE, toString(em["cpe"]))
			} else {
				r.CPE = append(r.CPE, toString(e))
			}
		}
	case string:
		r.CPE = toList(v)
	}
	if wp, ok := decodeEmbedded(pick("wordpress")).(map[string]any); ok {
		r.WPPlugins, r.WPThemes = toList(wp["plugins"]), toList(wp["themes"])
	}
	h, _ := decodeEmbedded(pick("header", "headers", "response_header")).(map[string]any)
	setHeaders(r, h, str("raw_header"))
	asn, _ := decodeEmbedded(pick("asn")).(map[string]any)
	setASN(r, asn)
	tls, _ := decodeEmbedded(pick("tls", "tls_grab")).(map[string]any)
	setTLS(r, tls)
	return r
}

func setHeaders(r *model.Record, h map[string]any, raw string) {
	if len(h) > 0 {
		names := make([]string, 0, len(h))
		for k := range h {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			name := strings.ReplaceAll(strings.ToLower(k), "_", "-")
			vals, ok := h[k].([]any)
			if !ok {
				vals = []any{h[k]}
			}
			for _, v := range vals {
				addHeader(r, name, toString(v))
			}
		}
		return
	}
	for _, line := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && !strings.ContainsAny(k, " \t") {
			addHeader(r, strings.ToLower(k), strings.TrimSpace(v))
		}
	}
}

func addHeader(r *model.Record, name, value string) {
	r.Headers = append(r.Headers, name+": "+value)
	switch name {
	case "server":
		if r.WebServer == "" {
			r.WebServer = value
		}
	case "location":
		if r.Location == "" {
			r.Location = value
		}
	}
}

func setASN(r *model.Record, m map[string]any) {
	if len(m) == 0 {
		return
	}
	get := func(a, b string) string {
		if v := toString(m[a]); v != "" {
			return v
		}
		return toString(m[b])
	}
	r.ASN = strings.TrimSpace(get("as_number", "as-number") + " " + get("as_name", "as-name"))
}

func setTLS(r *model.Record, m map[string]any) {
	if len(m) == 0 {
		return
	}
	get := func(name string) any {
		if v, ok := m[name]; ok {
			return v
		}
		return m[strings.ReplaceAll(name, "_", "-")]
	}
	seen := map[string]bool{}
	for _, n := range append(toList(get("subject_cn")), toList(get("subject_an"))...) {
		if n = strings.ToLower(n); n != "" && !seen[n] {
			seen[n] = true
			r.TLSNames = append(r.TLSNames, n)
		}
	}
	for _, f := range []string{"expired", "self_signed", "mismatched", "revoked", "untrusted"} {
		if toBool(get(f)) {
			r.TLSFlags = append(r.TLSFlags, strings.ReplaceAll(f, "_", "-"))
		}
	}
}

// decodeEmbedded turns a CSV cell that holds JSON back into a value.
func decodeEmbedded(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	if t := strings.TrimSpace(s); t != "" && (t[0] == '{' || t[0] == '[') {
		var out any
		if json.Unmarshal([]byte(t), &out) == nil {
			return out
		}
	}
	return s
}

func toString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, toString(e))
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprint(v)
}

func toInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	}
	return 0
}

func toBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(t))
		return b
	}
	return false
}

func toList(v any) []string {
	switch t := decodeEmbedded(v).(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s := toString(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		t = strings.Trim(strings.TrimSpace(t), "[]")
		if t == "" {
			return nil
		}
		sep := ","
		if !strings.Contains(t, ",") && strings.Contains(t, ";") {
			sep = ";"
		}
		parts := strings.Split(t, sep)
		out := parts[:0]
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	case nil:
		return nil
	default:
		return []string{toString(t)}
	}
}

// decodeCSVRow maps one CSV row to a record. httpx prefixes cells that could
// be read as spreadsheet formulas with a quote, which is undone here.
func decodeCSVRow(header, row []string) (*model.Record, error) {
	m := make(map[string]any, len(header))
	for i, name := range header {
		if i >= len(row) {
			break
		}
		v := row[i]
		if len(v) > 1 && v[0] == '\'' && strings.IndexByte("=+-@", v[1]) >= 0 {
			v = v[1:]
		}
		if v != "" {
			m[name] = v
		}
	}
	r := fromMap(m)
	r.Quality = qualityCSV
	if !finish(r) {
		return nil, errNotRecord
	}
	return r, nil
}
