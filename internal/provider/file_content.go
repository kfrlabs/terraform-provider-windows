// Package provider: content resolution helpers for the windows_file resource.
//
// These helpers turn the six mutually exclusive content inputs (content,
// content_base64, content_wo, content_base64_wo, source, source_url) into the
// single base64 payload that winclient.FileClient.Set streams to the host, and
// compute the SHA-256 used for drift detection (decision D-2).
package provider

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Supported values of the `encoding` attribute.
const (
	fileEncodingUTF8       = "utf8"
	fileEncodingUTF8BOM    = "utf8bom"
	fileEncodingUTF16LE    = "utf16le"
	fileEncodingUTF16LEBOM = "utf16lebom"
	fileEncodingASCII      = "ascii"
	fileEncodingLatin1     = "latin1"
)

// fileEncodings is the schema enum for `encoding`.
var fileEncodings = []string{
	fileEncodingUTF8, fileEncodingUTF8BOM, fileEncodingUTF16LE,
	fileEncodingUTF16LEBOM, fileEncodingASCII, fileEncodingLatin1,
}

// fileDownloadTimeout bounds a provider-side source_url download, including
// retries and backoff. The apply path additionally derives its context from
// the resource `timeouts` (create/update, default fileDefaultTimeout), so
// the effective deadline is whichever expires first.
const fileDownloadTimeout = 10 * time.Minute

// fileDownloadAttempts is the total number of provider-side download tries:
// the initial attempt plus two retries with a short backoff (#325).
const fileDownloadAttempts = 3

// fileDownloadRetryBackoff is the pause between provider-side download
// attempts.
const fileDownloadRetryBackoff = time.Second

// sourceURLTokenRegex matches URL-like tokens embedded in error messages
// (for example a redirect Location quoted by Go's redirect parser), so
// sanitizeDownloadError can redact tokens that are neither the raw
// source_url nor the URL recorded on the outer *url.Error.
var sourceURLTokenRegex = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

// fileUserAgent identifies provider-side source_url downloads. The provider
// version is not threaded through Configure (resources only receive the
// shared SSH client), so a constant token is used until version propagation
// exists; an explicit User-Agent entry in source_url_headers still wins.
const fileUserAgent = "terraform-provider-windows"

// encodeFileContent renders text content into the byte sequence to be written.
//
// The content is written verbatim: no line-ending translation happens here or
// on the host (EC-10). A HCL author on Linux who needs CRLF must put CRLF in
// the string.
func encodeFileContent(content, encoding string) ([]byte, error) {
	switch encoding {
	case "", fileEncodingUTF8:
		return []byte(content), nil

	case fileEncodingUTF8BOM:
		return append([]byte{0xEF, 0xBB, 0xBF}, []byte(content)...), nil

	case fileEncodingUTF16LE, fileEncodingUTF16LEBOM:
		units := utf16.Encode([]rune(content))
		out := make([]byte, 0, len(units)*2+2)
		if encoding == fileEncodingUTF16LEBOM {
			out = append(out, 0xFF, 0xFE)
		}
		var buf [2]byte
		for _, u := range units {
			binary.LittleEndian.PutUint16(buf[:], u)
			out = append(out, buf[0], buf[1])
		}
		return out, nil

	case fileEncodingASCII:
		for i, r := range content {
			if r > 0x7F {
				return nil, fmt.Errorf("content contains non-ASCII character %q at byte offset %d; use encoding = \"utf8\" instead", r, i)
			}
		}
		return []byte(content), nil

	case fileEncodingLatin1:
		if !utf8.ValidString(content) {
			return nil, fmt.Errorf("content is not valid UTF-8 and cannot be transcoded to latin1")
		}
		out := make([]byte, 0, len(content))
		for i, r := range content {
			if r > 0xFF {
				return nil, fmt.Errorf("content contains character %q at byte offset %d which has no latin1 representation", r, i)
			}
			out = append(out, byte(r)) //nolint:gosec // r <= 0xFF is checked above
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unsupported encoding %q (expected one of %s)", encoding, strings.Join(fileEncodings, ", "))
	}
}

// sha256Hex returns the lowercase hex SHA-256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readLocalSource reads a file from the machine running Terraform (`source`).
// Failures surface at plan time rather than mid-apply.
//
// The read is bounded at winclient.FileMaxContentBytes (#635): an oversized
// source fails fast with the limit error instead of being loaded fully into
// memory first (both the plan-time hash and the apply-time read go through
// resolveInlineBytes). The path is Stat'ed before it is opened so that a
// non-regular file (device, FIFO, directory) is rejected without blocking
// on Open, and an oversized regular file is rejected without reading it;
// the LimitReader cap then also bounds a file that grows between Stat and
// read, mirroring readDownloadBody.
func readLocalSource(path string) ([]byte, error) {
	info, err := os.Stat(path) // #nosec G304 -- the path is operator-supplied Terraform configuration by design
	if err != nil {
		return nil, fmt.Errorf("cannot read source file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cannot read source file %q: not a regular file", path)
	}
	if info.Size() > winclient.FileMaxContentBytes {
		return nil, fmt.Errorf("%q is larger than the %d byte limit of windows_file", path, winclient.FileMaxContentBytes)
	}

	f, err := os.Open(path) // #nosec G304 -- the path is operator-supplied Terraform configuration by design
	if err != nil {
		return nil, fmt.Errorf("cannot read source file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	// Re-validate the opened file, which may have grown or been swapped
	// between Stat and Open.
	info, err = f.Stat()
	if err != nil {
		return nil, fmt.Errorf("cannot read source file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cannot read source file %q: not a regular file", path)
	}
	if info.Size() > winclient.FileMaxContentBytes {
		return nil, fmt.Errorf("%q is larger than the %d byte limit of windows_file", path, winclient.FileMaxContentBytes)
	}

	// Cap the read one byte above the limit so an oversized file is detected
	// without buffering the whole thing.
	b, err := io.ReadAll(io.LimitReader(f, winclient.FileMaxContentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read source file %q: %w", path, err)
	}
	if int64(len(b)) > winclient.FileMaxContentBytes {
		return nil, fmt.Errorf("%q is larger than the %d byte limit of windows_file", path, winclient.FileMaxContentBytes)
	}
	return b, nil
}

// downloadSource fetches source_url provider-side (download_on = "terraform").
//
// The fetch runs under fileDownloadTimeout (further bounded by the resource
// timeouts the apply path puts on ctx) and retries transient failures —
// transport errors and HTTP 5xx — up to fileDownloadAttempts total tries.
// Permanent failures (invalid URL, HTTP 4xx, oversized body) fail fast.
//
// Every error leaving this function carries only the redacted URL
// (winclient.RedactSourceURL: scheme, host and path — never userinfo, query
// or fragment), including errors derived from *url.Error (#617). The
// configured source_url_headers are forwarded only while the hostname is
// unchanged and the scheme has not downgraded from https to http: a redirect
// that only changes the port on the same hostname keeps them, but once they
// are stripped in a redirect chain they stay stripped for that chain, even
// if a later hop returns to the original hostname or scheme. Stripping is
// monotonic because Go's net/http re-copies the initial request's headers
// into every redirect request, so comparing only with the previous hop
// would resurrect stripped headers on a later same-host hop.
func downloadSource(ctx context.Context, url string, headers map[string]string, insecureSkipVerify bool) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, fileDownloadTimeout)
	defer cancel()

	redacted := winclient.RedactSourceURL(url)

	// stripped tracks, per redirect chain, whether the configured headers
	// must be withheld. It is reset when len(via) == 1 — the first redirect
	// of a new chain — because this client (and closure) is reused across
	// downloadSource retries, so a leftover true from a previous chain must
	// not strip a fresh chain's hops. Once stripped in a chain it stays
	// stripped for that chain, including a later hop that returns to the
	// original hostname or scheme: Go's makeHeadersCopier re-copies the
	// initial request's headers at every hop, so comparing only with the
	// previous hop would resurrect them on hop 3+.
	stripped := false
	client := &http.Client{
		Timeout: fileDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				// Message deliberately contains no URL from the
				// redirect chain (Go wraps this error in a
				// *url.Error, which downloadSource sanitises).
				return errors.New("stopped after 10 redirects")
			}
			if len(via) == 0 {
				return nil
			}
			if len(via) == 1 {
				stripped = false
			}
			prev := via[len(via)-1]
			origin := via[0]
			stripped = stripped ||
				!strings.EqualFold(req.URL.Hostname(), prev.URL.Hostname()) ||
				(strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http")) ||
				!strings.EqualFold(req.URL.Hostname(), origin.URL.Hostname()) ||
				(strings.EqualFold(origin.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http"))
			if stripped {
				for k := range headers {
					req.Header.Del(k)
				}
			}
			return nil
		},
	}
	if insecureSkipVerify {
		// Clone the default transport so proxy settings (HTTP_PROXY,
		// HTTPS_PROXY, NO_PROXY) and other defaults survive the opt-out.
		// Building a bare &http.Transport{} would silently bypass the
		// operator's proxy, which is both a connectivity and a
		// data-exfiltration surprise.
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok || base == nil {
			return nil, fmt.Errorf("invalid source_url %q: cannot configure insecure transport", redacted)
		}
		cloned := base.Clone()
		cloned.TLSClientConfig = &tls.Config{
			// #nosec G402 -- explicit, documented opt-out for internal CAs;
			// the provider raises a warning diagnostic when it is enabled.
			InsecureSkipVerify: true,
		}
		client.Transport = cloned
	}

	var lastErr error
	for attempt := 1; attempt <= fileDownloadAttempts; attempt++ {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			// Never wrap the parse error: its message embeds the raw
			// URL (possibly with userinfo/query). Report a generic
			// reason against the redacted URL instead (#617).
			return nil, fmt.Errorf("invalid source_url %q: invalid URL", redacted)
		}
		req.Header.Set("User-Agent", fileUserAgent)
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("downloading %q failed: %w", redacted, sanitizeDownloadError(err, url, redacted))
		} else {
			body, retryable, readErr := readDownloadBody(resp, redacted)
			_ = resp.Body.Close()
			if readErr == nil {
				return body, nil
			}
			if !retryable {
				return nil, readErr
			}
			lastErr = readErr
		}

		if attempt < fileDownloadAttempts {
			select {
			case <-reqCtx.Done():
				return nil, lastErr
			case <-time.After(fileDownloadRetryBackoff):
			}
		}
	}
	return nil, lastErr
}

// sanitizeDownloadError rebuilds a *url.Error returned by client.Do so
// neither its URL field nor its message can leak the raw source_url
// (#617): the URL is replaced by redacted, and the wrapped error's message
// is scrubbed of both the raw URL and the URL Go recorded (the latter
// differs after redirects and keeps the username/query even though Go
// strips the password). After those exact replacements, every remaining
// URL-like token is redacted via winclient.RedactSourceURL: inner errors
// can embed a third URL that is neither string — for example Go's
// "failed to parse Location" message quoting the redirect target with
// userinfo and query intact. The wrapped error is kept verbatim when
// scrubbing leaves its message unchanged, preserving errors.Is behaviour
// for context cancellation and similar; a scrubbed message replaces it.
// Non-URL errors get the same scrub when they contain a URL.
func sanitizeDownloadError(err error, rawURL, redacted string) error {
	if err == nil {
		return nil
	}
	// scrub applies the exact replacements first (rawURL, then any extra
	// exact strings such as the URL Go recorded on a *url.Error), then
	// redacts every remaining URL-like token so differently-shaped URLs
	// embedded in inner errors cannot leak userinfo, query or fragment.
	scrub := func(msg string, exacts ...string) string {
		if rawURL != "" {
			msg = strings.ReplaceAll(msg, rawURL, redacted)
		}
		for _, exact := range exacts {
			if exact != "" && exact != rawURL {
				msg = strings.ReplaceAll(msg, exact, redacted)
			}
		}
		return sourceURLTokenRegex.ReplaceAllStringFunc(msg, func(token string) string {
			return winclient.RedactSourceURL(token)
		})
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		inner := uerr.Err
		if inner != nil {
			msg := inner.Error()
			if scrubbed := scrub(msg, uerr.URL); scrubbed != msg {
				inner = errors.New(scrubbed)
			}
		}
		return &url.Error{Op: uerr.Op, URL: redacted, Err: inner}
	}
	if msg := err.Error(); strings.Contains(msg, "://") {
		if scrubbed := scrub(msg); scrubbed != msg {
			return errors.New(scrubbed)
		}
	}
	return err
}

// readDownloadBody consumes a download response. The retryable flag reports
// whether the caller should try again: HTTP 5xx only. Every other failure —
// 4xx, an unreadable body, or a body past the size cap — is permanent.
// redactedURL must already be redacted (winclient.RedactSourceURL): it is
// embedded verbatim in every error this helper returns (#617).
func readDownloadBody(resp *http.Response, redactedURL string) (body []byte, retryable bool, err error) {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		err = fmt.Errorf("downloading %q returned HTTP %d", redactedURL, resp.StatusCode)
		return nil, resp.StatusCode >= 500, err
	}

	// Cap the read one byte above the limit so an oversized body is detected
	// without buffering the whole thing.
	body, err = io.ReadAll(io.LimitReader(resp.Body, winclient.FileMaxContentBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("reading body of %q failed: %w", redactedURL, err)
	}
	if int64(len(body)) > winclient.FileMaxContentBytes {
		return nil, false, fmt.Errorf("%q returned more than the %d byte limit of windows_file; consider download_on = \"target\"",
			redactedURL, winclient.FileMaxContentBytes)
	}
	return body, false, nil
}

// encodeBase64 is a thin wrapper kept for symmetry and testability.
func encodeBase64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// stripBase64Whitespace removes all ASCII whitespace so wrapped or
// file()-sourced base64 (trailing newlines, CRLF line wraps, spaces) decodes.
// Standard base64 has no whitespace alphabet; rejecting it would turn
// legitimate PEM-style wrapping into a spurious invalid-input error.
func stripBase64Whitespace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			return -1
		}
		return r
	}, s)
}

// decodeBase64 validates and decodes a user-supplied base64 payload.
func decodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(stripBase64Whitespace(s))
	if err != nil {
		return nil, fmt.Errorf("value is not valid standard base64: %w", err)
	}
	return b, nil
}
