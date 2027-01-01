// Package model defines the data types that flow through HTTPXRay.
package model

import (
	"fmt"
	"strings"
)

// Record is one httpx result, normalised from any supported input format.
type Record struct {
	URL, FinalURL, Input      string
	Scheme, Host, Port, Path  string
	Query                     string
	Root, Subdomain           string // registrable domain, and the labels before it
	Method, Title, WebServer  string
	ContentType, Location     string
	HostIP, CDNName, CDNType  string
	Generator, Error, Favicon string
	JARM, ASN, Timestamp      string
	Body                      string
	StatusCode                int
	ContentLength             int
	Words, Lines              int
	Failed                    bool

	A, CNAME, Tech, CPE   []string
	Headers               []string // "name: value", lower-case names
	WPPlugins, WPThemes   []string
	TLSNames, TLSFlags    []string
	BodyDomains, Extracts []string
	ChainStatus           []int

	Class   string // response class, set by the engine
	Quality uint8  // how much the source format told us; used to merge duplicates
	Source  string
}

// Severity ranks how urgently a human should look at a finding. HTTPXRay never
// touches the target, so a severity is a triage priority, not proof of a bug.
type Severity uint8

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// Severities lists every severity, highest first.
var Severities = []Severity{Critical, High, Medium, Low, Info}

func (s Severity) String() string {
	if int(s) < len(severityNames) {
		return severityNames[s]
	}
	return "unknown"
}

// ParseSeverity reads a severity name.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(strings.TrimSpace(v), n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", v)
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) (err error) {
	*s, err = ParseSeverity(string(b))
	return err
}

// Confidence says how sure the evidence makes us that the match is what the
// rule says it is.
type Confidence uint8

// Confidences, lowest first.
const (
	Tentative Confidence = iota
	Firm
	Certain
)

var confidenceNames = [...]string{"tentative", "firm", "certain"}

func (c Confidence) String() string {
	if int(c) < len(confidenceNames) {
		return confidenceNames[c]
	}
	return "unknown"
}

// ParseConfidence reads a confidence name.
func ParseConfidence(v string) (Confidence, error) {
	for i, n := range confidenceNames {
		if strings.EqualFold(strings.TrimSpace(v), n) {
			return Confidence(i), nil
		}
	}
	return 0, fmt.Errorf("unknown confidence %q (want tentative, firm or certain)", v)
}

// MarshalText implements encoding.TextMarshaler.
func (c Confidence) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *Confidence) UnmarshalText(b []byte) (err error) {
	*c, err = ParseConfidence(string(b))
	return err
}

// Response classes derived from the status code. Signature files may assign
// more specific ones, such as "waf-challenge" or "parked".
const (
	ClassUnknown     = "unknown"
	ClassLive        = "live"
	ClassRedirect    = "redirect"
	ClassAuth        = "auth"
	ClassForbidden   = "forbidden"
	ClassNotFound    = "not-found"
	ClassRateLimited = "rate-limited"
	ClassClientError = "client-error"
	ClassServerError = "server-error"
	ClassFailed      = "failed"
)

// ClassOfStatus returns the default response class of a status code.
func ClassOfStatus(code int, failed bool) string {
	switch {
	case failed:
		return ClassFailed
	case code == 401 || code == 407:
		return ClassAuth
	case code == 403:
		return ClassForbidden
	case code == 404 || code == 410:
		return ClassNotFound
	case code == 429:
		return ClassRateLimited
	case code >= 200 && code < 300:
		return ClassLive
	case code >= 300 && code < 400:
		return ClassRedirect
	case code >= 400 && code < 500:
		return ClassClientError
	case code >= 500:
		return ClassServerError
	}
	return ClassUnknown
}

// RuleMeta is the descriptive part of a rule, shared by all its findings.
type RuleMeta struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Category    string     `json:"category"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Tags        []string   `json:"tags,omitempty"`
	Description string     `json:"description,omitempty"`
	NextSteps   string     `json:"next_steps,omitempty"`
	References  []string   `json:"references,omitempty"`
}

// HasTag reports whether the rule carries a tag.
func (m *RuleMeta) HasTag(tag string) bool {
	for _, t := range m.Tags {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

// Finding is one rule matching one asset.
type Finding struct {
	Rule     *RuleMeta
	Field    string // the field that matched
	Evidence string // what matched in it
	New      bool   // the baseline does not have it
}

// Asset is a deduplicated URL with its findings.
type Asset struct {
	URL, Host, Root, IP  string
	Title, WebServer     string
	Tech, CNAME          []string
	Location, CDNName    string
	CDNType, ContentType string
	Class                string
	StatusCode           int
	ContentLength        int
	Words                int
	Score                int
	Findings             []Finding
	Fingerprint          uint64
	Secrets              []string // sensitive text found on it, for masking
	Change, Was          string   // difference from the baseline, if there is one
}
