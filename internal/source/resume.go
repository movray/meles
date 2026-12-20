package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// maxResumeFailures bounds the attempts to resume a download in a row
// without receiving any new bytes.
const maxResumeFailures = 3

// resumingTransport continues a response body that breaks off midway with
// an HTTP Range request from the byte where it stopped. meles stops reading
// a layer while clamd scans a large file of it, sometimes for minutes, and
// proxies reset such a connection: ingress-nginx in front of Harbor after
// 60 s (send_timeout). go-containerregistry sees one continuous body and
// still verifies the digest at its end.
//
// It sits below go-containerregistry's auth transport: a resumed request is
// a clone of the original one, with its Authorization header. After a
// redirect (e.g. to a CDN) the redirected request is resumed. Both expire
// during a long scan: the token of a registry after minutes, the signed URL
// of a CDN within an hour. A rejected request then goes back to the
// registry with a new token, see renew.
//
// A response without Content-Length is resumed as well: a pull-through
// cache such as Harbor's proxy cache streams a blob it does not hold yet
// from the upstream registry without one. Its size is then taken from the
// answer to a HEAD request, or else from the Content-Range of the first
// resumed response.
type resumingTransport struct {
	inner http.RoundTripper
	log   *slog.Logger
	// keychain authenticates at the registry for renew; without one, a
	// rejected resume fails.
	keychain authn.Keychain
	// backoff is the pause before the n-th attempt in a row (n >= 1).
	backoff func(n int) time.Duration
}

func newResumingTransport(inner http.RoundTripper, log *slog.Logger) *resumingTransport {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &resumingTransport{inner: inner, log: log, backoff: func(n int) time.Duration { return time.Duration(n) * time.Second }}
}

func (t *resumingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.inner.RoundTrip(req)
	if err != nil || req.Method != http.MethodGet || req.Header.Get("Range") != "" ||
		res.StatusCode != http.StatusOK || res.ContentLength == 0 {
		return res, err
	}
	res.Body = &resumingBody{t: t, req: req, body: res.Body, size: res.ContentLength}
	return res, nil
}

type resumingBody struct {
	t    *resumingTransport
	req  *http.Request
	body io.ReadCloser
	// size is the length of the whole body, -1 while it is unknown.
	size int64
	off  int64
	// broken is the error that ended the current body; the next Read
	// resumes.
	broken   error
	failures int
}

func (b *resumingBody) Read(p []byte) (int, error) {
	for {
		if b.broken != nil {
			if err := b.resume(); err != nil {
				return 0, err
			}
		}
		n, err := b.body.Read(p)
		b.off += int64(n)
		if n > 0 {
			b.failures = 0
		}
		switch {
		case err == nil:
			return n, nil
		case errors.Is(err, io.EOF) && (b.size < 0 || b.off >= b.size):
			// Without a known size a clean end is taken as the end; a
			// short blob still fails go-containerregistry's size and
			// digest checks.
			return n, io.EOF
		case errors.Is(err, io.EOF):
			err = io.ErrUnexpectedEOF
		}
		b.broken = err
		if n > 0 {
			return n, nil
		}
	}
}

// resume requests the rest of the body. It gives up on a cancelled request
// and after maxResumeFailures attempts without new bytes, returning the
// error that broke the body.
func (b *resumingBody) resume() error {
	ctx := b.req.Context()
	b.body.Close()
	// Not the query: signed CDN URLs carry credentials there.
	where := b.req.URL.Host + b.req.URL.Path
	if b.failures == 0 {
		b.t.log.Info("download broke off, resuming", "url", where, "offset", b.off, "size", b.size, "err", b.broken)
	}
	cause := b.broken
	for {
		if ctx.Err() != nil || b.failures >= maxResumeFailures {
			return cause
		}
		b.failures++
		if b.failures > 1 {
			select {
			case <-time.After(b.t.backoff(b.failures - 1)):
			case <-ctx.Done():
				return cause
			}
		}
		body, err := b.reopen(ctx)
		if err == nil {
			b.body, b.broken = body, nil
			return nil
		}
		b.t.log.Warn("resuming download failed", "url", where, "offset", b.off, "attempt", b.failures, "err", err)
		cause = fmt.Errorf("%w (resuming at byte %d: %v)", b.broken, b.off, err)
	}
}

// reopen requests the body from b.off. A server that ignores the Range
// header sends it whole; the bytes already read are skipped.
func (b *resumingBody) reopen(ctx context.Context) (io.ReadCloser, error) {
	if b.size < 0 {
		b.size = b.headSize(ctx)
	}
	req := b.req.Clone(ctx)
	// With an explicit end where the size is known: some registries reject
	// "bytes=N-", the size is then asked for first with HEAD.
	byteRange := fmt.Sprintf("bytes=%d-%d", b.off, b.size-1)
	if b.size < 0 {
		byteRange = fmt.Sprintf("bytes=%d-", b.off)
	}
	req.Header.Set("Range", byteRange)
	res, err := b.t.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden) && b.t.keychain != nil {
		res.Body.Close()
		if res, err = b.t.renew(ctx, origin(b.req), byteRange); err != nil {
			return nil, err
		}
		// Further resumes use the new URL and go on from there.
		b.req = res.Request
	}
	switch res.StatusCode {
	case http.StatusPartialContent:
		cr := res.Header.Get("Content-Range")
		if b.size < 0 {
			size, ok := contentRangeSize(cr, b.off)
			if !ok {
				res.Body.Close()
				return nil, fmt.Errorf("unexpected Content-Range %q", cr)
			}
			b.size = size
			return res.Body, nil
		}
		if want := fmt.Sprintf("bytes %d-%d/", b.off, b.size-1); !strings.HasPrefix(cr, want) {
			res.Body.Close()
			return nil, fmt.Errorf("unexpected Content-Range %q", cr)
		}
		return res.Body, nil
	case http.StatusOK:
		if b.size < 0 && res.ContentLength > 0 {
			b.size = res.ContentLength
		}
		if b.size >= 0 && res.ContentLength != b.size {
			res.Body.Close()
			return nil, fmt.Errorf("size changed from %d to %d", b.size, res.ContentLength)
		}
		if _, err := io.CopyN(io.Discard, res.Body, b.off); err != nil {
			res.Body.Close()
			return nil, fmt.Errorf("skip %d bytes: %w", b.off, err)
		}
		return res.Body, nil
	}
	res.Body.Close()
	return nil, fmt.Errorf("HTTP %s", res.Status)
}

func (b *resumingBody) Close() error { return b.body.Close() }

// headSize asks for the length of the body with a HEAD request, -1 if it
// does not tell it. A signed CDN URL may refuse HEAD; the resume then asks
// for an open-ended range.
func (b *resumingBody) headSize(ctx context.Context) int64 {
	req := b.req.Clone(ctx)
	req.Method = http.MethodHead
	res, err := b.t.inner.RoundTrip(req)
	if err != nil {
		return -1
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength <= 0 || res.ContentLength <= b.off {
		return -1
	}
	return res.ContentLength
}

// contentRangeSize returns the complete length from a Content-Range
// "bytes off-last/size" that starts at off and runs to the end; a size of
// "*" or a range that ends early is refused.
func contentRangeSize(cr string, off int64) (int64, bool) {
	rng, total, ok := strings.Cut(strings.TrimPrefix(cr, "bytes "), "/")
	if !ok || !strings.HasPrefix(cr, "bytes ") {
		return 0, false
	}
	first, last, ok := strings.Cut(rng, "-")
	if !ok {
		return 0, false
	}
	f, err1 := strconv.ParseInt(first, 10, 64)
	l, err2 := strconv.ParseInt(last, 10, 64)
	size, err3 := strconv.ParseInt(total, 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || f != off || l != size-1 || size <= off {
		return 0, false
	}
	return size, true
}

// origin returns the URL of the request at the start of req's redirects:
// the one at the registry.
func origin(req *http.Request) *url.URL {
	for req.Response != nil && req.Response.Request != nil {
		req = req.Response.Request
	}
	return req.URL
}

// renew requests a byte range of the blob at u, a URL of the registry, with
// a new token. The redirect it follows leads to a newly signed URL.
func (t *resumingTransport) renew(ctx context.Context, u *url.URL, byteRange string) (*http.Response, error) {
	path, _, ok := strings.Cut(strings.TrimPrefix(u.Path, "/v2/"), "/blobs/")
	if !ok {
		return nil, fmt.Errorf("renew access: %s is not a blob URL", u.Host+u.Path)
	}
	var nopts []name.Option
	if u.Scheme == "http" {
		nopts = append(nopts, name.Insecure)
	}
	repo, err := name.NewRepository(u.Host+"/"+path, nopts...)
	if err != nil {
		return nil, fmt.Errorf("renew access: %w", err)
	}
	auth, err := authn.Resolve(ctx, t.keychain, repo)
	if err != nil {
		return nil, fmt.Errorf("renew access to %s: %w", repo, err)
	}
	t.log.Info("access to the download expired, requesting it anew", "repository", repo.String())
	rt, err := transport.NewWithContext(ctx, repo.Registry, auth, t.inner, []string{repo.Scope(transport.PullScope)})
	if err != nil {
		return nil, fmt.Errorf("renew access to %s: %w", repo, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("renew access to %s: %w", repo, err)
	}
	req.Header.Set("Range", byteRange)
	res, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("renew access to %s: %w", repo, err)
	}
	return res, nil
}
