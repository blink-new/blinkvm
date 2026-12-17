package stored

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"
)

const (
	fastFrameBytes           = 1 << 20       // 1 MiB raw frame size matching blink-store delta::FRAME
	fastSealTagBytes         = 16            // AES-256-GCM tag bytes matching blink-store seal::TAG
	fastSealAlg              = "aes-256-gcm" // matching blink-store seal::ALG
	fastSigPrefix            = "img1"        // matching blink-store sign::PREFIX
	fastS3PartBytes          = 4 << 20       // 4 MiB range batches for parallel cross-region saturation
	fastS3Workers            = 32            // concurrent HTTP/1.1 range workers
	fastSpeculativeTailBytes = 64 << 10      // 64 KiB speculative suffix GET for encrypted SealedTable trailer
	fastMaxHeadBytes         = 16 << 20      // safety cap for head GET responses
	fastMaxDeltaBytes        = 512 << 20     // allows worst-case fragmented 16-64 GiB delta.json and pack indexes
	fastMaxNamesSize         = 64 << 20      // safety cap for sealed table frame
	fastCKState              = "vmstate"     // matching blink-store delta::CK_STATE
	fastCKMem                = "mem"         // matching blink-store delta::CK_MEM
	fastCKDisk               = "rootfs.ext4" // matching blink-store delta::CK_DISK
	emptySHA256Hex           = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// fastFetcher is an optional fast path implemented by BlinkStore when FetchHeldTimed has already
// verified the head is not deleted (both before raise and again immediately after Fetch).
type fastFetcher interface {
	FetchVerifiedHead(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error
}

var zstdDecPool = sync.Pool{
	New: func() any {
		d, err := zstd.NewReader(
			nil,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(1<<24),
			zstd.WithDecoderMaxMemory(fastFrameBytes),
		)
		if err != nil {
			panic(err)
		}
		return d
	},
}

func (b *BlinkStore) httpClient() *http.Client {
	if b.HTTPClient != nil {
		return b.HTTPClient
	}
	b.httpOnce.Do(func() {
		tr := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 64,
			MaxConnsPerHost:     64,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
			// Force HTTP/1.1 persistent keep-alive connections so parallel S3 range GETs use
			// independent TCP congestion windows instead of head-of-line blocking on one HTTP/2 stream.
			ForceAttemptHTTP2:  false,
			TLSNextProto:       make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
			DisableCompression: true,
		}
		b.fastClient = &http.Client{
			Transport: tr,
			Timeout:   60 * time.Second,
		}
	})
	return b.fastClient
}

type s3Creds struct {
	accessKey    string
	secretKey    string
	sessionToken string
}

func (b *BlinkStore) s3Creds(ctx context.Context) (s3Creds, error) {
	var c s3Creds
	if b.Env != nil {
		env, err := b.Env(ctx)
		if err != nil {
			return c, err
		}
		c = credsFromEnv(env)
	} else {
		c.accessKey = os.Getenv("AWS_ACCESS_KEY_ID")
		c.secretKey = os.Getenv("AWS_SECRET_ACCESS_KEY")
		c.sessionToken = os.Getenv("AWS_SESSION_TOKEN")
	}
	if c.accessKey == "" || c.secretKey == "" {
		return c, errors.New("stored s3: missing AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY")
	}
	return c, nil
}

func (b *BlinkStore) s3URL(key string) (rawURL, host, canonicalURI string, err error) {
	encodedKey := encodeS3Path(key)
	if b.Endpoint != "" {
		base := strings.TrimRight(b.Endpoint, "/")
		u, err := url.Parse(base)
		if err != nil {
			return "", "", "", fmt.Errorf("stored s3: invalid endpoint: %w", err)
		}
		prefix := strings.TrimRight(u.EscapedPath(), "/")
		canonicalURI = prefix + "/" + encodeS3Segment(b.Bucket) + "/" + encodedKey
		return u.Scheme + "://" + u.Host + canonicalURI, u.Host, canonicalURI, nil
	}
	host = fmt.Sprintf("%s.s3.%s.amazonaws.com", b.Bucket, b.Region)
	canonicalURI = "/" + encodedKey
	return "https://" + host + canonicalURI, host, canonicalURI, nil
}

func encodeS3Path(key string) string {
	parts := strings.Split(strings.TrimLeft(key, "/"), "/")
	for i, p := range parts {
		parts[i] = encodeS3Segment(p)
	}
	return strings.Join(parts, "/")
}

func encodeS3Segment(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

type s3Signer struct {
	creds     s3Creds
	region    string
	dateStamp string
	scope     string
	kSigning  []byte
	// role: creds are the instance role's (a read signed with them counts in RoleReads).
	role bool
}

func newS3Signer(creds s3Creds, region string, now time.Time) *s3Signer {
	dateStamp := now.UTC().Format("20060102")
	kDate := hmacSHA256([]byte("AWS4"+creds.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return &s3Signer{
		creds:     creds,
		region:    region,
		dateStamp: dateStamp,
		scope:     fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region),
		kSigning:  kSigning,
	}
}

func (s *s3Signer) sign(req *http.Request, host, canonicalURI, payloadHash string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]
	if dateStamp != s.dateStamp {
		signS3Request(req, host, canonicalURI, s.region, s.creds, payloadHash, now)
		return
	}
	signS3RequestWithKey(req, host, canonicalURI, s.creds, s.scope, s.kSigning, payloadHash, amzDate)
}

func signS3Request(req *http.Request, host, canonicalURI, region string, creds s3Creds, payloadHash string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	kDate := hmacSHA256([]byte("AWS4"+creds.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signS3RequestWithKey(req, host, canonicalURI, creds, scope, kSigning, payloadHash, amzDate)
}

func signS3RequestWithKey(req *http.Request, host, canonicalURI string, creds s3Creds, scope string, kSigning []byte, payloadHash, amzDate string) {
	req.Host = host
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.sessionToken)
	}

	// Sign host and every x-amz-* plus conditional/range headers deterministically.
	hdrs := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if creds.sessionToken != "" {
		hdrs["x-amz-security-token"] = creds.sessionToken
	}
	for _, k := range []string{"if-match", "if-none-match", "range"} {
		if v := req.Header.Get(k); v != "" {
			hdrs[k] = strings.TrimSpace(v)
		}
	}
	names := make([]string, 0, len(hdrs))
	for k := range hdrs {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHdrs strings.Builder
	for _, k := range names {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(hdrs[k])
		canonHdrs.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")
	canonReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		"", // no query string for head/delta/blob GET & PUT
		canonHdrs.String(),
		signedHeaders,
		payloadHash,
	}, "\n")
	canonHash := sha256.Sum256([]byte(canonReq))
	sts := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", amzDate, scope, canonHash)
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(sts)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.accessKey, scope, signedHeaders, sig,
	))
}

type retryableErr struct {
	err error
}

func (e retryableErr) Error() string { return e.err.Error() }
func (e retryableErr) Unwrap() error { return e.err }

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusInternalServerError ||
		code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

func s3DoRetry(ctx context.Context, fn func() error) error {
	var last error
	backoffs := [...]time.Duration{100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond}
	for attempt := 0; attempt < 4; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		var re retryableErr
		if !errors.As(err, &re) {
			return err
		}
		last = re.err
		if attempt == len(backoffs) {
			break
		}
		timer := time.NewTimer(backoffs[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return last
}

func headObjectKey(r Ref) string {
	return fmt.Sprintf("state/%s/%s/head", r.Team, r.ID)
}

func taggedObjectKey(r Ref, seq int64, digest, file string) string {
	return fmt.Sprintf("state/%s/%s/r%d-%s/%s", r.Team, r.ID, seq, digest[:tagHex], file)
}

func (b *BlinkStore) fastGetHead(ctx context.Context, r Ref) (Head, string, error) {
	key := headObjectKey(r)
	ctx = withReadRef(ctx, r)
	// An operation with presigned reads that lacks the head's (or holds an expiring one) asks for it first.
	if rd := ReadsFrom(ctx); rd != nil && rd.Bucket == b.Bucket {
		if _, ok := rd.get(key); !ok {
			rd.Ensure(ctx, []string{key})
		}
	}
	var head Head
	var etag string
	var found bool
	err := s3DoRetry(ctx, func() error {
		resp, err := b.doRead(ctx, http.MethodGet, key, "", nil, true)
		if err != nil {
			return readErr(ctx, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			found = false
			return nil
		}
		if isRetryableStatus(resp.StatusCode) {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return retryableErr{fmt.Errorf("s3 GET %s: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(body)))}
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("s3 GET %s: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, fastMaxHeadBytes+1))
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return retryableErr{fmt.Errorf("s3 GET %s body: %w", key, err)}
		}
		if len(body) > fastMaxHeadBytes {
			return fmt.Errorf("s3 GET %s: head exceeds %d bytes", key, fastMaxHeadBytes)
		}
		et := strings.TrimSpace(resp.Header.Get("ETag"))
		if et == "" {
			return errors.New("stored head-get: the head has no ETag")
		}
		var h Head
		if err := json.Unmarshal(body, &h); err != nil {
			return fmt.Errorf("stored head-get: %w", err)
		}
		head, etag, found = h, et, true
		return nil
	})
	if err != nil {
		return Head{}, "", err
	}
	if !found {
		return Head{}, "", nil
	}
	return head, etag, nil
}

func (b *BlinkStore) fastPutHead(ctx context.Context, r Ref, h Head, etag string) (bool, error) {
	body, err := json.Marshal(h)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])
	key := headObjectKey(r)
	rawURL, host, canonURI, err := b.s3URL(key)
	if err != nil {
		return false, err
	}
	var written bool
	err = s3DoRetry(ctx, func() error {
		creds, err := b.writeCreds(ctx, r)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, rawURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(body))
		if etag == "" {
			req.Header.Set("If-None-Match", "*")
		} else {
			req.Header.Set("If-Match", etag)
		}
		signS3Request(req, host, canonURI, b.Region, creds, payloadHash, time.Now())
		resp, err := b.httpClient().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return retryableErr{err}
		}
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
			written = true
			return nil
		}
		if resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict {
			written = false
			return nil
		}
		if isRetryableStatus(resp.StatusCode) {
			return retryableErr{fmt.Errorf("s3 PUT %s: HTTP %d", key, resp.StatusCode)}
		}
		if resp.StatusCode == http.StatusForbidden {
			return writeRefusedf("s3 PUT %s: HTTP 403 %s", key, s3ErrorCode(msg))
		}
		return fmt.Errorf("s3 PUT %s: HTTP %d", key, resp.StatusCode)
	})
	if err != nil {
		return false, err
	}
	return written, nil
}

var errS3NotFound = errors.New("s3 object not found")

func packIndexKey(r Ref, seq int64) string {
	return fmt.Sprintf("state/%s/pack/r%d.json", r.Team, seq)
}

func (b *BlinkStore) fastHeadObject(ctx context.Context, key string) (int64, error) {
	return b.fastHeadObjectWithSigner(ctx, nil, key)
}

func (b *BlinkStore) fastHeadObjectWithSigner(ctx context.Context, signer *s3Signer, key string) (int64, error) {
	var size int64
	attempt := 0
	err := s3DoRetry(ctx, func() error {
		resp, err := b.doRead(ctx, http.MethodHead, key, "", signer, attempt > 0)
		attempt++
		if err != nil {
			return readErr(ctx, err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("s3 HEAD %s: %w", key, errS3NotFound)
		}
		if isRetryableStatus(resp.StatusCode) {
			return retryableErr{fmt.Errorf("s3 HEAD %s: HTTP %d", key, resp.StatusCode)}
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("s3 HEAD %s: HTTP %d", key, resp.StatusCode)
		}
		if resp.ContentLength < 0 {
			return fmt.Errorf("s3 HEAD %s: missing content-length", key)
		}
		size = resp.ContentLength
		return nil
	})
	return size, err
}

func (b *BlinkStore) fastGetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	return b.fastGetBytesWithSigner(ctx, nil, key, maxBytes)
}

func (b *BlinkStore) fastGetBytesWithSigner(ctx context.Context, signer *s3Signer, key string, maxBytes int64) ([]byte, error) {
	var out []byte
	attempt := 0
	err := s3DoRetry(ctx, func() error {
		resp, err := b.doRead(ctx, http.MethodGet, key, "", signer, attempt > 0)
		attempt++
		if err != nil {
			return readErr(ctx, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("s3 GET %s: %w", key, errS3NotFound)
		}
		if isRetryableStatus(resp.StatusCode) {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return retryableErr{fmt.Errorf("s3 GET %s: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))}
		}
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("s3 GET %s: HTTP %d: %s", key, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return retryableErr{fmt.Errorf("s3 GET %s body: %w", key, err)}
		}
		if int64(len(body)) > maxBytes {
			return fmt.Errorf("s3 GET %s: response exceeds %d bytes", key, maxBytes)
		}
		out = body
		return nil
	})
	return out, err
}

func (b *BlinkStore) fastGetRange(ctx context.Context, key string, off, length uint64, fn func(io.Reader) error) error {
	return b.fastGetRangeWithSigner(ctx, nil, key, off, length, fn)
}

func (b *BlinkStore) fastGetRangeWithSigner(ctx context.Context, signer *s3Signer, key string, off, length uint64, fn func(io.Reader) error) error {
	if length == 0 {
		return fn(bytes.NewReader(nil))
	}
	rangeHdr := fmt.Sprintf("bytes=%d-%d", off, off+length-1)
	attempt := 0
	return s3DoRetry(ctx, func() error {
		resp, err := b.doRead(ctx, http.MethodGet, key, rangeHdr, signer, attempt > 0)
		attempt++
		if err != nil {
			return readErr(ctx, err)
		}
		defer resp.Body.Close()
		if isRetryableStatus(resp.StatusCode) {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return retryableErr{fmt.Errorf("s3 GET %s (%s): HTTP %d: %s", key, rangeHdr, resp.StatusCode, strings.TrimSpace(string(msg)))}
		}
		if resp.StatusCode != http.StatusPartialContent {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return fmt.Errorf("s3 GET %s (%s): HTTP %d (want 206): %s", key, rangeHdr, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		if resp.ContentLength >= 0 && uint64(resp.ContentLength) != length {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return retryableErr{fmt.Errorf("s3 GET %s (%s): content-length %d != %d", key, rangeHdr, resp.ContentLength, length)}
		}
		if err := fn(resp.Body); err != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			return err
		}
		// Drain any trailing bytes (there should be none) so the TCP connection returns cleanly to the pool.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil
	})
}

// parseContentRange parses an HTTP Content-Range header ("bytes <start>-<end>/<total>").
func parseContentRange(hdr string) (start, end, total uint64, ok bool) {
	rest, has := strings.CutPrefix(strings.TrimSpace(hdr), "bytes ")
	if !has {
		return 0, 0, 0, false
	}
	rng, totStr, has := strings.Cut(rest, "/")
	if !has {
		return 0, 0, 0, false
	}
	loStr, hiStr, has := strings.Cut(rng, "-")
	if !has {
		return 0, 0, 0, false
	}
	lo, err1 := strconv.ParseUint(loStr, 10, 64)
	hi, err2 := strconv.ParseUint(hiStr, 10, 64)
	tot, err3 := strconv.ParseUint(totStr, 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || lo > hi || hi >= tot {
		return 0, 0, 0, false
	}
	return lo, hi, tot, true
}

type speculativeTail struct {
	data  []byte
	start uint64
	total uint64
	ok    bool
}

// fastGetSuffixWithSigner speculatively fetches the last tailBytes of key via RFC 9110 suffix range ("bytes=-N")
// in parallel with delta.json so encrypted rounds avoid a second S3 RTT for their SealedTable trailer. Any failure or
// unsupported response returns ok=false so the caller falls back cleanly to exact fastGetRangeWithSigner.
func (b *BlinkStore) fastGetSuffixWithSigner(ctx context.Context, signer *s3Signer, key string, tailBytes uint64) speculativeTail {
	resp, err := b.doRead(ctx, http.MethodGet, key, fmt.Sprintf("bytes=-%d", tailBytes), signer, false)
	if err != nil {
		return speculativeTail{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return speculativeTail{}
	}
	start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
	if !ok || end+1 != total {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return speculativeTail{}
	}
	wantLen := end - start + 1
	if wantLen > tailBytes {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return speculativeTail{}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(wantLen)+1))
	if err != nil || uint64(len(body)) != wantLen {
		return speculativeTail{}
	}
	return speculativeTail{data: body, start: start, total: total, ok: true}
}

// --- Wire structs matching engine/store/src/delta.rs field order byte-for-byte ---

type wirePart struct {
	Size  uint64      `json:"size"`
	Runs  [][2]uint64 `json:"runs"`
	Bytes uint64      `json:"bytes"`
}

type wireBlob struct {
	Blake3      string   `json:"blake3"`
	Bytes       uint64   `json:"bytes"`
	RawBytes    uint64   `json:"raw_bytes"`
	Codec       string   `json:"codec"`
	Frames      []uint32 `json:"frames"`
	FrameHashes []string `json:"frame_hashes,omitempty"`
}

type wireNamedFile struct {
	Name  string `json:"name"`
	Bytes uint64 `json:"bytes"`
}

type wirePackRef struct {
	Key    string `json:"key"`
	Offset uint64 `json:"offset"`
	Length uint64 `json:"length"`
}

type wireEnc struct {
	Alg        string `json:"alg"`
	Kid        string `json:"kid"`
	NamesBytes uint64 `json:"names_bytes"`
}

type wireDelta struct {
	Version    uint32          `json:"version"`
	Kind       string          `json:"kind"`
	Parent     string          `json:"parent"`
	Base       string          `json:"base"`
	StateBytes uint64          `json:"state_bytes"`
	Mem        wirePart        `json:"mem"`
	Disk       wirePart        `json:"disk"`
	Blob       wireBlob        `json:"blob"`
	Files      []wireNamedFile `json:"files,omitempty"`
	Pack       *wirePackRef    `json:"pack,omitempty"`
	Sig        *string         `json:"sig,omitempty"`
	Enc        *wireEnc        `json:"enc,omitempty"`
}

type wireSealedTable struct {
	Names       []string `json:"names"`
	FrameHashes []string `json:"frame_hashes"`
	Blake3      string   `json:"blake3"`
}

type wireSigClaims struct {
	Kid      string `json:"kid"`
	Domain   string `json:"domain"`
	Image    string `json:"image"`
	Manifest string `json:"manifest"`
	Iat      uint64 `json:"iat"`
}

// digest computes Delta::digest() matching engine/store/src/delta.rs byte-for-byte.
func (d *wireDelta) digest() (string, error) {
	cp := *d
	cp.Pack = nil
	cp.Sig = nil
	cp.Enc = nil
	if cp.Mem.Runs == nil {
		cp.Mem.Runs = [][2]uint64{}
	}
	if cp.Disk.Runs == nil {
		cp.Disk.Runs = [][2]uint64{}
	}
	if cp.Blob.Frames == nil {
		cp.Blob.Frames = []uint32{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&cp); err != nil {
		return "", err
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := blake3.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (d *wireDelta) storedFrameLen(i int) uint64 {
	n := uint64(d.Blob.Frames[i])
	if d.Enc != nil {
		n += fastSealTagBytes
	}
	return n
}

// --- Ed25519 img1 signature verification matching engine/store/src/sign.rs ---

type parsedImageKey struct {
	kid string
	pub ed25519.PublicKey
}

func parseImagePublicKeys(raw []string) ([]parsedImageKey, error) {
	out := make([]parsedImageKey, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("image public key is not base64url: %w", err)
		}
		if len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("image public key is %d bytes, want 32", len(b))
		}
		kid := base64.RawURLEncoding.EncodeToString(b)[:16]
		out = append(out, parsedImageKey{kid: kid, pub: ed25519.PublicKey(b)})
	}
	return out, nil
}

func verifyDeltaSignature(token string, keys []parsedImageKey, domain, imageName, wantDigest string) error {
	if len(keys) == 0 {
		return errors.New("delta verification requires at least one image public key")
	}
	parts := strings.SplitN(strings.TrimSpace(token), ".", 3)
	if len(parts) != 3 {
		return errors.New("an image signature has three dot-separated parts")
	}
	prefix, claimsB64, sigB64 := parts[0], parts[1], parts[2]
	if prefix != fastSigPrefix {
		return fmt.Errorf("not an image signature (prefix %q, want %q)", prefix, fastSigPrefix)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(claimsB64)
	if err != nil {
		return fmt.Errorf("signature claims are not base64url: %w", err)
	}
	var claims wireSigClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return fmt.Errorf("signature claims: %w", err)
	}
	var pub ed25519.PublicKey
	for _, k := range keys {
		if k.kid == claims.Kid {
			pub = k.pub
			break
		}
	}
	if pub == nil {
		return fmt.Errorf("signed with image key %q, which this host does not hold", claims.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("signature is not base64url: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("signature is not 64 bytes")
	}
	signedPayload := []byte(prefix + "." + claimsB64)
	if !ed25519.Verify(pub, signedPayload, sig) {
		return fmt.Errorf("signature does not verify with image key %q", claims.Kid)
	}
	if claims.Domain != domain {
		return fmt.Errorf("delta is signed for trust domain %q, not %q", claims.Domain, domain)
	}
	if claims.Image != imageName {
		return fmt.Errorf("delta is signed for %q, not %q", claims.Image, imageName)
	}
	if claims.Manifest != wantDigest {
		return errors.New("the signature covers a different delta")
	}
	return nil
}

// --- AES-256-GCM frame sealing matching engine/store/src/seal.rs ---

type sealOpener struct {
	aead   cipher.AEAD
	prefix string
	name   string
	seq    uint64
	digest string
}

func newSealOpener(keys []Key, kid, prefix, name string, seq uint64, digest string) (*sealOpener, error) {
	for _, k := range keys {
		if k.Kid != kid {
			continue
		}
		// Verify kid matches SHA-256("blink-store key id" || key)[:16] just like seal::parse_keys.
		if KidOf(k.Secret) != kid {
			return nil, fmt.Errorf("key id %s does not match key bytes", kid)
		}
		blk, err := aes.NewCipher(k.Secret[:])
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		return &sealOpener{aead: aead, prefix: prefix, name: name, seq: seq, digest: digest}, nil
	}
	return nil, fmt.Errorf("no key %s for this delta (keys follow the sandbox's lease)", kid)
}

func (o *sealOpener) open(dst []byte, frame uint32, sealed []byte) ([]byte, error) {
	var seqBuf [8]byte
	var frameBuf [4]byte
	binary.BigEndian.PutUint64(seqBuf[:], o.seq)
	binary.BigEndian.PutUint32(frameBuf[:], frame)

	nh := blake3.New()
	_, _ = nh.Write([]byte("blink-store nonce v1\x00"))
	_, _ = nh.Write(seqBuf[:])
	_, _ = nh.Write(frameBuf[:])
	_, _ = nh.Write([]byte(o.digest))
	nonceSum := nh.Sum(nil)

	aad := make([]byte, 0, 32+len(o.prefix)+len(o.name)+len(o.digest))
	aad = append(aad, "blink-store/v1\x00"...)
	aad = append(aad, o.prefix...)
	aad = append(aad, 0)
	aad = append(aad, o.name...)
	aad = append(aad, 0)
	aad = append(aad, seqBuf[:]...)
	aad = append(aad, frameBuf[:]...)
	aad = append(aad, o.digest...)

	plain, err := o.aead.Open(dst[:0], nonceSum[:12], sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("frame %d does not open: wrong key, or not this sandbox's, upload's or delta's frame", frame)
	}
	return plain, nil
}

func fastFrameHashHex(stored []byte) string {
	sum := blake3.Sum256(stored)
	return hex.EncodeToString(sum[:16])
}

func parseFastCodec(codec string) (zstdCompressed bool, err error) {
	if codec == "none" {
		return false, nil
	}
	if rest, ok := strings.CutPrefix(codec, "zstd:"); ok {
		if _, err := strconv.Atoi(rest); err != nil {
			return false, fmt.Errorf("unknown codec %q", codec)
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown codec %q", codec)
}

func checkDeltaFileName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") ||
		name == fastCKState || name == fastCKMem || name == fastCKDisk {
		return fmt.Errorf("a delta names a disallowed file %q", name)
	}
	return nil
}

type writeSeg struct {
	rawStart uint64
	length   uint64
	fileIdx  int
	fileOff  uint64
}

type frameBatch struct {
	firstFrame int
	count      int
	blobOff    uint64
	length     uint64
}

// VerifyChain verifies live against S3 that every delta in chain is present, readable, matches its recorded BLAKE3
// digest and Ed25519 signature, has an authentic sealed trailer (when encrypted), and has a blob object whose size
// matches the signed frame layout. Used before evicting a local NVMe checkpoint so the host never drops the only copy.
func (b *BlinkStore) VerifyChain(ctx context.Context, r Ref, chain []Delta, keys []Key) error {
	if len(chain) == 0 {
		return errors.New("stored verify: empty chain")
	}
	if b.Bucket == "" {
		return errors.New("stored verify: no bucket configured")
	}
	imgKeys, err := parseImagePublicKeys(b.publicKeys())
	if err != nil {
		return err
	}
	if len(imgKeys) == 0 {
		return errors.New("stored verify: no image public keys configured")
	}
	ctx = withReadRef(ctx, r)
	signer, err := b.chainSigner(ctx, r, chain)
	if err != nil {
		return err
	}
	prefix := "state/" + r.Team
	domain := Domain(r.Team)
	errs := make([]error, len(chain))
	var wg sync.WaitGroup
	for idx, cd := range chain {
		wg.Add(1)
		go func(i int, d Delta) {
			defer wg.Done()
			if len(d.Digest) < tagHex {
				errs[i] = fmt.Errorf("round %d: digest %q is too short", d.Seq, d.Digest)
				return
			}
			dKey := taggedObjectKey(r, d.Seq, d.Digest, "delta.json")
			var wd wireDelta
			raw, err := b.fastGetBytesWithSigner(ctx, signer, dKey, fastMaxDeltaBytes)
			if errors.Is(err, errS3NotFound) {
				pRaw, pErr := b.fastGetBytesWithSigner(ctx, signer, packIndexKey(r, d.Seq), fastMaxDeltaBytes)
				if pErr != nil {
					errs[i] = fmt.Errorf("round %d: %w (pack fallback: %v)", d.Seq, err, pErr)
					return
				}
				var packIdx map[string]wireDelta
				if pErr := json.Unmarshal(pRaw, &packIdx); pErr != nil {
					errs[i] = fmt.Errorf("round %d pack index: %w", d.Seq, pErr)
					return
				}
				packed, ok := packIdx[r.ID]
				if !ok {
					errs[i] = fmt.Errorf("round %d: %s is not in pack index", d.Seq, r.ID)
					return
				}
				wd = packed
			} else if err != nil {
				errs[i] = fmt.Errorf("round %d: %w", d.Seq, err)
				return
			} else if err := json.Unmarshal(raw, &wd); err != nil {
				errs[i] = fmt.Errorf("round %d delta.json: %w", d.Seq, err)
				return
			}
			blobKey := taggedObjectKey(r, d.Seq, d.Digest, "blob")
			var blobOff uint64
			if wd.Pack != nil {
				blobKey = wd.Pack.Key
				blobOff = wd.Pack.Offset
			}
			var framesBytes uint64
			for fi := range wd.Blob.Frames {
				fl := wd.storedFrameLen(fi)
				if framesBytes > ^uint64(0)-fl {
					errs[i] = fmt.Errorf("round %d: frame length overflow", d.Seq)
					return
				}
				framesBytes += fl
			}
			expectedDeltaBytes := framesBytes
			if wd.Enc != nil {
				if wd.Enc.Alg != fastSealAlg {
					errs[i] = fmt.Errorf("round %d: sealed with %q, want %q", d.Seq, wd.Enc.Alg, fastSealAlg)
					return
				}
				if wd.Enc.NamesBytes == 0 || wd.Enc.NamesBytes > fastMaxNamesSize {
					errs[i] = fmt.Errorf("round %d: invalid names_bytes %d", d.Seq, wd.Enc.NamesBytes)
					return
				}
				if expectedDeltaBytes > ^uint64(0)-wd.Enc.NamesBytes {
					errs[i] = fmt.Errorf("round %d: blob length overflow", d.Seq)
					return
				}
				expectedDeltaBytes += wd.Enc.NamesBytes
				opener, err := newSealOpener(keys, wd.Enc.Kid, prefix, r.ID, uint64(d.Seq), d.Digest)
				if err != nil {
					errs[i] = fmt.Errorf("round %d: %w", d.Seq, err)
					return
				}
				if blobOff > ^uint64(0)-framesBytes {
					errs[i] = fmt.Errorf("round %d: pack offset overflow", d.Seq)
					return
				}
				var tablePlain []byte
				if err := b.fastGetRangeWithSigner(ctx, signer, blobKey, blobOff+framesBytes, wd.Enc.NamesBytes, func(rd io.Reader) error {
					sealed := make([]byte, wd.Enc.NamesBytes)
					if _, err := io.ReadFull(rd, sealed); err != nil {
						return retryableErr{fmt.Errorf("read sealed table: %w", err)}
					}
					p, err := opener.open(nil, uint32(len(wd.Blob.Frames)), sealed)
					if err != nil {
						return err
					}
					tablePlain = p
					return nil
				}); err != nil {
					errs[i] = fmt.Errorf("round %d sealed table: %w", d.Seq, err)
					return
				}
				var tbl wireSealedTable
				if err := json.Unmarshal(tablePlain, &tbl); err != nil {
					errs[i] = fmt.Errorf("round %d sealed table json: %w", d.Seq, err)
					return
				}
				if len(tbl.Names) != len(wd.Files) || len(tbl.FrameHashes) != len(wd.Blob.Frames) {
					errs[i] = fmt.Errorf("round %d: sealed table counts (%d files, %d frames) mismatch delta (%d, %d)",
						d.Seq, len(tbl.Names), len(tbl.FrameHashes), len(wd.Files), len(wd.Blob.Frames))
					return
				}
				for fi := range wd.Files {
					wd.Files[fi].Name = tbl.Names[fi]
				}
				wd.Blob.FrameHashes = tbl.FrameHashes
				wd.Blob.Blake3 = tbl.Blake3
			}
			gotDigest, err := wd.digest()
			if err != nil {
				errs[i] = fmt.Errorf("round %d digest: %w", d.Seq, err)
				return
			}
			if wd.Sig == nil || *wd.Sig == "" {
				errs[i] = fmt.Errorf("round %d: delta is not signed", d.Seq)
				return
			}
			if err := verifyDeltaSignature(*wd.Sig, imgKeys, domain, r.ID, gotDigest); err != nil {
				errs[i] = fmt.Errorf("round %d: %w", d.Seq, err)
				return
			}
			if gotDigest != d.Digest {
				errs[i] = fmt.Errorf("round %d holds delta %s, not the recorded %s", d.Seq, gotDigest, d.Digest)
				return
			}
			objSize, err := b.fastHeadObjectWithSigner(ctx, signer, blobKey)
			if err != nil {
				errs[i] = fmt.Errorf("round %d blob head: %w", d.Seq, err)
				return
			}
			if wd.Pack == nil {
				if uint64(objSize) != expectedDeltaBytes {
					errs[i] = fmt.Errorf("round %d blob size %d != expected %d", d.Seq, objSize, expectedDeltaBytes)
					return
				}
			} else {
				if blobOff > ^uint64(0)-expectedDeltaBytes || uint64(objSize) < blobOff+expectedDeltaBytes {
					errs[i] = fmt.Errorf("round %d pack blob size %d < required %d+%d", d.Seq, objSize, blobOff, expectedDeltaBytes)
					return
				}
			}
			if wd.Enc == nil && expectedDeltaBytes > 0 {
				if err := b.fastGetRangeWithSigner(ctx, signer, blobKey, blobOff, 1, func(rd io.Reader) error {
					var b1 [1]byte
					_, err := io.ReadFull(rd, b1[:])
					return err
				}); err != nil {
					errs[i] = fmt.Errorf("round %d blob read probe: %w", d.Seq, err)
					return
				}
			}
		}(idx, cd)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// FetchVerifiedHead is called by FetchHeldTimed when head deletion has already been checked in
// precheck/raise and will be verified again in post-head immediately after Fetch returns.
func (b *BlinkStore) FetchVerifiedHead(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	if !b.NativeS3 {
		return b.pull(ctx, r, chain, keys, base, out, true)
	}
	return b.fastPull(ctx, r, chain, keys, base, out, false)
}

func (b *BlinkStore) fastPull(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string, refuseDeleted bool) error {
	if len(chain) == 0 {
		return errors.New("stored fetch: empty chain")
	}
	imgKeys, err := parseImagePublicKeys(b.publicKeys())
	if err != nil {
		return err
	}
	if len(imgKeys) == 0 {
		return errors.New("stored fetch: no image public keys configured")
	}
	if refuseDeleted {
		h, etag, err := b.fastGetHead(ctx, r)
		if err != nil {
			return err
		}
		if etag != "" && h.Deleted {
			return ErrDeleted
		}
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	statePath := filepath.Join(out, fastCKState)
	memPath := filepath.Join(out, fastCKMem)
	diskPath := filepath.Join(out, fastCKDisk)

	ctx = withReadRef(ctx, r)
	signer, err := b.chainSigner(ctx, r, chain)
	if err != nil {
		return err
	}

	// Reflink base mem and rootfs in parallel with fetching the first round's delta.json.
	type reflinkRes struct{ err error }
	reflinkCh := make(chan reflinkRes, 1)
	go func() {
		_ = os.Remove(memPath)
		if err := copyFile(filepath.Join(base, fastCKMem), memPath); err != nil {
			reflinkCh <- reflinkRes{fmt.Errorf("reflink mem: %w", err)}
			return
		}
		_ = os.Remove(diskPath)
		if err := copyFile(filepath.Join(base, fastCKDisk), diskPath); err != nil {
			reflinkCh <- reflinkRes{fmt.Errorf("reflink disk: %w", err)}
			return
		}
		reflinkCh <- reflinkRes{}
	}()

	prefix := "state/" + r.Team
	domain := Domain(r.Team)

	// Fetch and verify all round indexes in parallel while reflink runs; for encrypted rounds, speculatively fetch the
	// last 64 KiB of the blob in parallel with delta.json to save a full S3 RTT on SealedTable retrieval.
	type roundIndex struct {
		seq     int64
		delta   wireDelta
		blobKey string
		blobOff uint64
		opener  *sealOpener
		err     error
	}
	indexes := make([]roundIndex, len(chain))
	var idxWG sync.WaitGroup
	for idx, cd := range chain {
		idxWG.Add(1)
		go func(i int, d Delta) {
			defer idxWG.Done()
			if len(d.Digest) < tagHex {
				indexes[i].err = fmt.Errorf("round %d: digest %q is too short", d.Seq, d.Digest)
				return
			}
			defaultBlobKey := taggedObjectKey(r, d.Seq, d.Digest, "blob")
			var specTailCh chan speculativeTail
			var specCancel context.CancelFunc
			if d.Kid != "" {
				var specCtx context.Context
				specCtx, specCancel = context.WithCancel(ctx)
				specTailCh = make(chan speculativeTail, 1)
				go func() {
					specTailCh <- b.fastGetSuffixWithSigner(specCtx, signer, defaultBlobKey, fastSpeculativeTailBytes)
				}()
			}
			stopSpec := func() {
				if specCancel != nil {
					specCancel()
					<-specTailCh
					specCancel = nil
					specTailCh = nil
				}
			}
			defer stopSpec()

			dKey := taggedObjectKey(r, d.Seq, d.Digest, "delta.json")
			var wd wireDelta
			raw, err := b.fastGetBytesWithSigner(ctx, signer, dKey, fastMaxDeltaBytes)
			if errors.Is(err, errS3NotFound) {
				stopSpec()
				pRaw, pErr := b.fastGetBytesWithSigner(ctx, signer, packIndexKey(r, d.Seq), fastMaxDeltaBytes)
				if pErr != nil {
					indexes[i].err = fmt.Errorf("round %d: %w (pack fallback: %v)", d.Seq, err, pErr)
					return
				}
				var packIdx map[string]wireDelta
				if pErr := json.Unmarshal(pRaw, &packIdx); pErr != nil {
					indexes[i].err = fmt.Errorf("round %d pack index: %w", d.Seq, pErr)
					return
				}
				packed, ok := packIdx[r.ID]
				if !ok {
					indexes[i].err = fmt.Errorf("round %d: %s is not in pack index", d.Seq, r.ID)
					return
				}
				wd = packed
			} else if err != nil {
				indexes[i].err = fmt.Errorf("round %d: %w", d.Seq, err)
				return
			} else if err := json.Unmarshal(raw, &wd); err != nil {
				indexes[i].err = fmt.Errorf("round %d delta.json: %w", d.Seq, err)
				return
			}
			blobKey := defaultBlobKey
			var blobOff uint64
			if wd.Pack != nil {
				blobKey = wd.Pack.Key
				blobOff = wd.Pack.Offset
			}
			var opener *sealOpener
			if wd.Enc != nil {
				if wd.Enc.Alg != fastSealAlg {
					indexes[i].err = fmt.Errorf("round %d: sealed with %q, want %q", d.Seq, wd.Enc.Alg, fastSealAlg)
					return
				}
				if wd.Enc.NamesBytes == 0 || wd.Enc.NamesBytes > fastMaxNamesSize {
					indexes[i].err = fmt.Errorf("round %d: invalid names_bytes %d", d.Seq, wd.Enc.NamesBytes)
					return
				}
				op, err := newSealOpener(keys, wd.Enc.Kid, prefix, r.ID, uint64(d.Seq), d.Digest)
				if err != nil {
					indexes[i].err = fmt.Errorf("round %d: %w", d.Seq, err)
					return
				}
				opener = op
				var tableOff uint64
				for fi := range wd.Blob.Frames {
					tableOff += wd.storedFrameLen(fi)
				}
				var tablePlain []byte
				if wd.Pack == nil && specTailCh != nil {
					spec := <-specTailCh
					specCancel()
					specCancel = nil
					specTailCh = nil
					if spec.ok && spec.total == tableOff+wd.Enc.NamesBytes && spec.start <= tableOff &&
						uint64(len(spec.data)) >= tableOff-spec.start+wd.Enc.NamesBytes {
						off := tableOff - spec.start
						p, err := opener.open(nil, uint32(len(wd.Blob.Frames)), spec.data[off:off+wd.Enc.NamesBytes])
						if err != nil {
							indexes[i].err = fmt.Errorf("round %d sealed table: %w", d.Seq, err)
							return
						}
						tablePlain = p
					}
				} else {
					stopSpec()
				}
				if tablePlain == nil {
					if err := b.fastGetRangeWithSigner(ctx, signer, blobKey, blobOff+tableOff, wd.Enc.NamesBytes, func(rd io.Reader) error {
						sealed := make([]byte, wd.Enc.NamesBytes)
						if _, err := io.ReadFull(rd, sealed); err != nil {
							return retryableErr{fmt.Errorf("read sealed table: %w", err)}
						}
						p, err := opener.open(nil, uint32(len(wd.Blob.Frames)), sealed)
						if err != nil {
							return err
						}
						tablePlain = p
						return nil
					}); err != nil {
						indexes[i].err = fmt.Errorf("round %d sealed table: %w", d.Seq, err)
						return
					}
				}
				var tbl wireSealedTable
				if err := json.Unmarshal(tablePlain, &tbl); err != nil {
					indexes[i].err = fmt.Errorf("round %d sealed table json: %w", d.Seq, err)
					return
				}
				if len(tbl.Names) != len(wd.Files) || len(tbl.FrameHashes) != len(wd.Blob.Frames) {
					indexes[i].err = fmt.Errorf("round %d: sealed table counts (%d files, %d frames) mismatch delta (%d, %d)",
						d.Seq, len(tbl.Names), len(tbl.FrameHashes), len(wd.Files), len(wd.Blob.Frames))
					return
				}
				for fi := range wd.Files {
					wd.Files[fi].Name = tbl.Names[fi]
				}
				wd.Blob.FrameHashes = tbl.FrameHashes
				wd.Blob.Blake3 = tbl.Blake3
			}
			gotDigest, err := wd.digest()
			if err != nil {
				indexes[i].err = fmt.Errorf("round %d digest: %w", d.Seq, err)
				return
			}
			if wd.Sig == nil || *wd.Sig == "" {
				indexes[i].err = fmt.Errorf("round %d: delta is not signed", d.Seq)
				return
			}
			if err := verifyDeltaSignature(*wd.Sig, imgKeys, domain, r.ID, gotDigest); err != nil {
				indexes[i].err = fmt.Errorf("round %d: %w", d.Seq, err)
				return
			}
			if gotDigest != d.Digest {
				indexes[i].err = fmt.Errorf("round %d holds delta %s, not the recorded %s", d.Seq, gotDigest, d.Digest)
				return
			}
			indexes[i] = roundIndex{seq: d.Seq, delta: wd, blobKey: blobKey, blobOff: blobOff, opener: opener}
		}(idx, cd)
	}
	idxWG.Wait()
	if rres := <-reflinkCh; rres.err != nil {
		return rres.err
	}
	for i := range indexes {
		if indexes[i].err != nil {
			return indexes[i].err
		}
	}

	// For multi-round chains where every round carries per-frame hashes, stream all rounds concurrently across one
	// shared worker pool while skipping frames completely overwritten by later rounds.
	if len(indexes) > 1 {
		allHashed := true
		for i := range indexes {
			if len(indexes[i].delta.Blob.FrameHashes) != len(indexes[i].delta.Blob.Frames) {
				allHashed = false
				break
			}
		}
		if allHashed {
			plan := make([]chainRoundPlan, len(indexes))
			for i := range indexes {
				plan[i] = chainRoundPlan{
					seq:     indexes[i].seq,
					blobKey: indexes[i].blobKey,
					blobOff: indexes[i].blobOff,
					delta:   &indexes[i].delta,
					opener:  indexes[i].opener,
				}
			}
			return b.fastApplyChainStreaming(ctx, signer, plan, statePath, memPath, diskPath, out)
		}
	}

	// Apply each round in chain order (single-round fast path or legacy whole-blob fallback).
	for i := range indexes {
		ri := &indexes[i]
		if err := b.fastApplyRoundStreamingWithSigner(ctx, signer, ri.blobKey, ri.blobOff, &ri.delta, statePath, memPath, diskPath, out, ri.opener); err != nil {
			return fmt.Errorf("round %d: %w", chain[i].Seq, err)
		}
	}
	return nil
}

func (b *BlinkStore) fastApplyRoundStreaming(
	ctx context.Context,
	blobKey string,
	blobOff uint64,
	d *wireDelta,
	statePath, memPath, diskPath, outDir string,
	opener *sealOpener,
) error {
	return b.fastApplyRoundStreamingWithSigner(ctx, nil, blobKey, blobOff, d, statePath, memPath, diskPath, outDir, opener)
}

func (b *BlinkStore) fastApplyRoundStreamingWithSigner(
	ctx context.Context,
	signer *s3Signer,
	blobKey string,
	blobOff uint64,
	d *wireDelta,
	statePath, memPath, diskPath, outDir string,
	opener *sealOpener,
) error {
	if len(d.Blob.FrameHashes) != len(d.Blob.Frames) {
		return b.fastApplyRoundWholeBlobWithSigner(ctx, signer, blobKey, blobOff, d, statePath, memPath, diskPath, outDir, opener)
	}
	isZstd, err := parseFastCodec(d.Blob.Codec)
	if err != nil {
		return err
	}

	segs, files, closeFiles, err := prepareDeltaOutputs(d, statePath, memPath, diskPath, outDir)
	if err != nil {
		return err
	}
	defer closeFiles()

	nFrames := len(d.Blob.Frames)
	if nFrames == 0 {
		if d.Blob.RawBytes != 0 {
			return fmt.Errorf("0 frames but raw_bytes=%d", d.Blob.RawBytes)
		}
		return nil
	}
	minRaw := uint64(nFrames-1) * uint64(fastFrameBytes)
	if d.Blob.RawBytes < minRaw || d.Blob.RawBytes > uint64(nFrames)*uint64(fastFrameBytes) {
		return fmt.Errorf("raw_bytes %d inconsistent with %d frames", d.Blob.RawBytes, nFrames)
	}

	// Build ~4 MiB contiguous whole-frame batches.
	var batches []frameBatch
	start, at, cnt := 0, uint64(0), 0
	var batchBytes uint64
	for i := 0; i < nFrames; i++ {
		flen := d.storedFrameLen(i)
		if flen == 0 {
			return fmt.Errorf("frame %d has zero stored length", i)
		}
		if cnt > 0 && batchBytes+flen > fastS3PartBytes {
			batches = append(batches, frameBatch{firstFrame: start, count: cnt, blobOff: at, length: batchBytes})
			at += batchBytes
			start, cnt, batchBytes = i, 0, 0
		}
		cnt++
		batchBytes += flen
	}
	if cnt > 0 {
		batches = append(batches, frameBatch{firstFrame: start, count: cnt, blobOff: at, length: batchBytes})
	}

	workers := fastS3Workers
	if len(batches) < workers {
		workers = len(batches)
	}
	workCh := make(chan frameBatch, len(batches))
	for _, bt := range batches {
		workCh <- bt
	}
	close(workCh)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var errOnce sync.Once
	var firstErr error
	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var zdec *zstd.Decoder
			if isZstd {
				zdec = zstdDecPool.Get().(*zstd.Decoder)
				defer zstdDecPool.Put(zdec)
			}
			var sealedBuf []byte
			var openedBuf []byte
			var rawBuf []byte
			for bt := range workCh {
				if runCtx.Err() != nil {
					return
				}
				err := b.fastGetRangeWithSigner(runCtx, signer, blobKey, blobOff+bt.blobOff, bt.length, func(rd io.Reader) error {
					for fi := bt.firstFrame; fi < bt.firstFrame+bt.count; fi++ {
						flen := int(d.storedFrameLen(fi))
						if cap(sealedBuf) < flen {
							sealedBuf = make([]byte, flen)
						} else {
							sealedBuf = sealedBuf[:flen]
						}
						if _, err := io.ReadFull(rd, sealedBuf); err != nil {
							if runCtx.Err() != nil {
								return runCtx.Err()
							}
							return retryableErr{fmt.Errorf("read frame %d: %w", fi, err)}
						}
						var stored []byte
						if opener != nil {
							var err error
							openedBuf, err = opener.open(openedBuf[:0], uint32(fi), sealedBuf)
							if err != nil {
								return err
							}
							stored = openedBuf
						} else {
							stored = sealedBuf
						}
						if fastFrameHashHex(stored) != d.Blob.FrameHashes[fi] {
							return fmt.Errorf("frame %d does not match its hash", fi)
						}
						var raw []byte
						if isZstd {
							var err error
							rawBuf, err = zdec.DecodeAll(stored, rawBuf[:0])
							if err != nil {
								return fmt.Errorf("frame %d zstd: %w", fi, err)
							}
							raw = rawBuf
						} else {
							raw = stored
						}
						wantRaw := uint64(fastFrameBytes)
						if fi == nFrames-1 {
							wantRaw = d.Blob.RawBytes - uint64(fi)*uint64(fastFrameBytes)
						}
						if uint64(len(raw)) != wantRaw {
							return fmt.Errorf("frame %d decoded to %d bytes, want %d", fi, len(raw), wantRaw)
						}
						if err := writeFrameToSegs(segs, files, uint64(fi)*uint64(fastFrameBytes), raw); err != nil {
							return err
						}
					}
					return nil
				})
				if err != nil {
					setErr(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// fastApplyRoundWholeBlob handles legacy deltas that omit frame_hashes by verifying the whole-blob BLAKE3.
func (b *BlinkStore) fastApplyRoundWholeBlob(
	ctx context.Context,
	blobKey string,
	blobOff uint64,
	d *wireDelta,
	statePath, memPath, diskPath, outDir string,
	opener *sealOpener,
) error {
	return b.fastApplyRoundWholeBlobWithSigner(ctx, nil, blobKey, blobOff, d, statePath, memPath, diskPath, outDir, opener)
}

func (b *BlinkStore) fastApplyRoundWholeBlobWithSigner(
	ctx context.Context,
	signer *s3Signer,
	blobKey string,
	blobOff uint64,
	d *wireDelta,
	statePath, memPath, diskPath, outDir string,
	opener *sealOpener,
) error {
	isZstd, err := parseFastCodec(d.Blob.Codec)
	if err != nil {
		return err
	}
	segs, files, closeFiles, err := prepareDeltaOutputs(d, statePath, memPath, diskPath, outDir)
	if err != nil {
		return err
	}
	defer closeFiles()

	var totalStored uint64
	for i := range d.Blob.Frames {
		totalStored += d.storedFrameLen(i)
	}
	sealed := make([]byte, totalStored)
	if totalStored > 0 {
		if err := b.fastGetRangeWithSigner(ctx, signer, blobKey, blobOff, totalStored, func(rd io.Reader) error {
			if _, err := io.ReadFull(rd, sealed); err != nil {
				return retryableErr{err}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	plain := make([]byte, 0, d.Blob.Bytes)
	var at uint64
	for i := range d.Blob.Frames {
		flen := d.storedFrameLen(i)
		chunk := sealed[at : at+flen]
		at += flen
		if opener != nil {
			op, err := opener.open(nil, uint32(i), chunk)
			if err != nil {
				return err
			}
			plain = append(plain, op...)
		} else {
			plain = append(plain, chunk...)
		}
	}
	sum := blake3.Sum256(plain)
	if hex.EncodeToString(sum[:]) != d.Blob.Blake3 {
		return errors.New("blob does not match its hash")
	}
	var zdec *zstd.Decoder
	if isZstd {
		zdec = zstdDecPool.Get().(*zstd.Decoder)
		defer zstdDecPool.Put(zdec)
	}
	var rawBuf []byte
	var pOff uint64
	nFrames := len(d.Blob.Frames)
	for i, fn := range d.Blob.Frames {
		stored := plain[pOff : pOff+uint64(fn)]
		pOff += uint64(fn)
		var raw []byte
		if isZstd {
			rawBuf, err = zdec.DecodeAll(stored, rawBuf[:0])
			if err != nil {
				return fmt.Errorf("frame %d zstd: %w", i, err)
			}
			raw = rawBuf
		} else {
			raw = stored
		}
		wantRaw := uint64(fastFrameBytes)
		if i == nFrames-1 {
			wantRaw = d.Blob.RawBytes - uint64(i)*uint64(fastFrameBytes)
		}
		if uint64(len(raw)) != wantRaw {
			return fmt.Errorf("frame %d decoded to %d bytes, want %d", i, len(raw), wantRaw)
		}
		if err := writeFrameToSegs(segs, files, uint64(i)*uint64(fastFrameBytes), raw); err != nil {
			return err
		}
	}
	return nil
}

func prepareDeltaOutputs(
	d *wireDelta,
	statePath, memPath, diskPath, outDir string,
) (segs []writeSeg, files []*os.File, cleanup func(), err error) {
	closeAll := func(fs []*os.File) {
		for _, f := range fs {
			if f != nil {
				_ = f.Close()
			}
		}
	}
	segs = make([]writeSeg, 0, 1+len(d.Files)+len(d.Mem.Runs)+len(d.Disk.Runs))
	segs = append(segs, writeSeg{rawStart: 0, length: d.StateBytes, fileIdx: 0, fileOff: 0})
	pos := d.StateBytes

	stateFile, err := os.OpenFile(statePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, nil, nil, err
	}
	files = append(files, stateFile)
	if err := stateFile.Truncate(int64(d.StateBytes)); err != nil {
		closeAll(files)
		return nil, nil, nil, err
	}

	memFile, err := os.OpenFile(memPath, os.O_WRONLY, 0)
	if err != nil {
		closeAll(files)
		return nil, nil, nil, err
	}
	files = append(files, memFile)
	if st, err := memFile.Stat(); err != nil {
		closeAll(files)
		return nil, nil, nil, err
	} else if uint64(st.Size()) != d.Mem.Size {
		closeAll(files)
		return nil, nil, nil, fmt.Errorf("%s is %d bytes, want %d", memPath, st.Size(), d.Mem.Size)
	}

	diskFile, err := os.OpenFile(diskPath, os.O_WRONLY, 0)
	if err != nil {
		closeAll(files)
		return nil, nil, nil, err
	}
	files = append(files, diskFile)
	if st, err := diskFile.Stat(); err != nil {
		closeAll(files)
		return nil, nil, nil, err
	} else if uint64(st.Size()) != d.Disk.Size {
		closeAll(files)
		return nil, nil, nil, fmt.Errorf("%s is %d bytes, want %d", diskPath, st.Size(), d.Disk.Size)
	}

	for i, nf := range d.Files {
		if err := checkDeltaFileName(nf.Name); err != nil {
			closeAll(files)
			return nil, nil, nil, err
		}
		f, err := os.OpenFile(filepath.Join(outDir, nf.Name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			closeAll(files)
			return nil, nil, nil, err
		}
		files = append(files, f)
		if err := f.Truncate(int64(nf.Bytes)); err != nil {
			closeAll(files)
			return nil, nil, nil, err
		}
		segs = append(segs, writeSeg{rawStart: pos, length: nf.Bytes, fileIdx: 3 + i, fileOff: 0})
		pos += nf.Bytes
	}

	for _, run := range d.Mem.Runs {
		if run[0]+run[1] > d.Mem.Size || run[0]+run[1] < run[0] {
			closeAll(files)
			return nil, nil, nil, fmt.Errorf("mem run [%d, %d) exceeds size %d", run[0], run[1], d.Mem.Size)
		}
		segs = append(segs, writeSeg{rawStart: pos, length: run[1], fileIdx: 1, fileOff: run[0]})
		pos += run[1]
	}
	for _, run := range d.Disk.Runs {
		if run[0]+run[1] > d.Disk.Size || run[0]+run[1] < run[0] {
			closeAll(files)
			return nil, nil, nil, fmt.Errorf("disk run [%d, %d) exceeds size %d", run[0], run[1], d.Disk.Size)
		}
		segs = append(segs, writeSeg{rawStart: pos, length: run[1], fileIdx: 2, fileOff: run[0]})
		pos += run[1]
	}
	if pos != d.Blob.RawBytes {
		closeAll(files)
		return nil, nil, nil, fmt.Errorf("runs hold %d bytes, the blob %d", pos, d.Blob.RawBytes)
	}
	return segs, files, func() { closeAll(files) }, nil
}

func writeFrameToSegs(segs []writeSeg, files []*os.File, r0 uint64, raw []byte) error {
	r1 := r0 + uint64(len(raw))
	k := sort.Search(len(segs), func(i int) bool {
		return segs[i].rawStart+segs[i].length > r0
	})
	for _, s := range segs[k:] {
		if s.rawStart >= r1 {
			break
		}
		a := max(s.rawStart, r0)
		b := min(s.rawStart+s.length, r1)
		if b <= a {
			continue
		}
		slice := raw[a-r0 : b-r0]
		if _, err := files[s.fileIdx].WriteAt(slice, int64(s.fileOff+(a-s.rawStart))); err != nil {
			return err
		}
	}
	return nil
}

type chainRoundPlan struct {
	seq     int64
	blobKey string
	blobOff uint64
	delta   *wireDelta
	opener  *sealOpener
}

type chainBatch struct {
	roundIdx   int
	firstFrame int
	count      int
	blobOff    uint64
	length     uint64
}

// mergeIntervals adds add to the sorted, non-overlapping half-open interval list base ([start, end)) and returns the
// merged sorted result.
func mergeIntervals(base, add [][2]uint64) [][2]uint64 {
	if len(add) == 0 {
		return base
	}
	all := make([][2]uint64, 0, len(base)+len(add))
	all = append(all, base...)
	for _, iv := range add {
		if iv[1] > iv[0] {
			all = append(all, iv)
		}
	}
	if len(all) == 0 {
		return nil
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i][0] != all[j][0] {
			return all[i][0] < all[j][0]
		}
		return all[i][1] < all[j][1]
	})
	out := all[:1]
	for _, iv := range all[1:] {
		last := &out[len(out)-1]
		if iv[0] <= last[1] {
			if iv[1] > last[1] {
				last[1] = iv[1]
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

// subtractCovered returns the disjoint half-open sub-intervals of [start, start+length) not covered by any interval in
// the sorted, non-overlapping covered slice.
func subtractCovered(start, length uint64, covered [][2]uint64) [][2]uint64 {
	if length == 0 {
		return nil
	}
	end := start + length
	if len(covered) == 0 {
		return [][2]uint64{{start, end}}
	}
	k := sort.Search(len(covered), func(i int) bool {
		return covered[i][1] > start
	})
	cur := start
	var out [][2]uint64
	for _, iv := range covered[k:] {
		if iv[0] >= end {
			break
		}
		if iv[0] > cur {
			out = append(out, [2]uint64{cur, iv[0]})
		}
		if iv[1] > cur {
			cur = iv[1]
		}
		if cur >= end {
			return out
		}
	}
	if cur < end {
		out = append(out, [2]uint64{cur, end})
	}
	return out
}

func frameTouchesSegs(segs []writeSeg, r0, r1 uint64) bool {
	if len(segs) == 0 || r1 <= r0 {
		return false
	}
	k := sort.Search(len(segs), func(i int) bool {
		return segs[i].rawStart+segs[i].length > r0
	})
	return k < len(segs) && segs[k].rawStart < r1
}

// fastApplyChainStreaming downloads and applies a multi-round chain concurrently across one shared worker pool.
// Walking rounds from newest to oldest determines the exact disjoint surviving output intervals (vmstate, named files,
// mem, rootfs.ext4) for every round so frames completely overwritten by later rounds are skipped and all surviving
// writes execute in parallel via WriteAt without overlapping byte ranges.
func (b *BlinkStore) fastApplyChainStreaming(
	ctx context.Context,
	signer *s3Signer,
	plan []chainRoundPlan,
	statePath, memPath, diskPath, outDir string,
) error {
	closeAll := func(fs []*os.File) {
		for _, f := range fs {
			if f != nil {
				_ = f.Close()
			}
		}
	}

	isZstd := make([]bool, len(plan))
	anyZstd := false
	for i, rp := range plan {
		z, err := parseFastCodec(rp.delta.Blob.Codec)
		if err != nil {
			return fmt.Errorf("round %d: %w", rp.seq, err)
		}
		isZstd[i] = z
		if z {
			anyZstd = true
		}
		nFrames := len(rp.delta.Blob.Frames)
		if nFrames == 0 {
			if rp.delta.Blob.RawBytes != 0 {
				return fmt.Errorf("round %d: 0 frames but raw_bytes=%d", rp.seq, rp.delta.Blob.RawBytes)
			}
		} else {
			minRaw := uint64(nFrames-1) * uint64(fastFrameBytes)
			if rp.delta.Blob.RawBytes < minRaw || rp.delta.Blob.RawBytes > uint64(nFrames)*uint64(fastFrameBytes) {
				return fmt.Errorf("round %d: raw_bytes %d inconsistent with %d frames", rp.seq, rp.delta.Blob.RawBytes, nFrames)
			}
		}
	}

	stateFile, err := os.OpenFile(statePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	files := []*os.File{stateFile}
	defer func() { closeAll(files) }()

	lastDelta := plan[len(plan)-1].delta
	if err := stateFile.Truncate(int64(lastDelta.StateBytes)); err != nil {
		return err
	}

	memFile, err := os.OpenFile(memPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	files = append(files, memFile)
	memSt, err := memFile.Stat()
	if err != nil {
		return err
	}

	diskFile, err := os.OpenFile(diskPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	files = append(files, diskFile)
	diskSt, err := diskFile.Stat()
	if err != nil {
		return err
	}

	roundSegs := make([][]writeSeg, len(plan))
	var coveredMem, coveredDisk [][2]uint64
	seenNamed := make(map[string]bool)

	for r := len(plan) - 1; r >= 0; r-- {
		d := plan[r].delta
		if uint64(memSt.Size()) != d.Mem.Size {
			return fmt.Errorf("round %d: %s is %d bytes, want %d", plan[r].seq, memPath, memSt.Size(), d.Mem.Size)
		}
		if uint64(diskSt.Size()) != d.Disk.Size {
			return fmt.Errorf("round %d: %s is %d bytes, want %d", plan[r].seq, diskPath, diskSt.Size(), d.Disk.Size)
		}
		segs := make([]writeSeg, 0, 1+len(d.Files)+len(d.Mem.Runs)+len(d.Disk.Runs))
		if r == len(plan)-1 && d.StateBytes > 0 {
			segs = append(segs, writeSeg{rawStart: 0, length: d.StateBytes, fileIdx: 0, fileOff: 0})
		}
		pos := d.StateBytes

		for _, nf := range d.Files {
			if err := checkDeltaFileName(nf.Name); err != nil {
				return fmt.Errorf("round %d: %w", plan[r].seq, err)
			}
			if !seenNamed[nf.Name] {
				seenNamed[nf.Name] = true
				f, err := os.OpenFile(filepath.Join(outDir, nf.Name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
				if err != nil {
					return fmt.Errorf("round %d: %w", plan[r].seq, err)
				}
				fIdx := len(files)
				files = append(files, f)
				if err := f.Truncate(int64(nf.Bytes)); err != nil {
					return fmt.Errorf("round %d: %w", plan[r].seq, err)
				}
				if nf.Bytes > 0 {
					segs = append(segs, writeSeg{rawStart: pos, length: nf.Bytes, fileIdx: fIdx, fileOff: 0})
				}
			}
			pos += nf.Bytes
		}

		var roundMemAdd [][2]uint64
		for _, run := range d.Mem.Runs {
			if run[0]+run[1] > d.Mem.Size || run[0]+run[1] < run[0] {
				return fmt.Errorf("round %d: mem run [%d, %d) exceeds size %d", plan[r].seq, run[0], run[1], d.Mem.Size)
			}
			for _, sub := range subtractCovered(run[0], run[1], coveredMem) {
				segs = append(segs, writeSeg{
					rawStart: pos + (sub[0] - run[0]),
					length:   sub[1] - sub[0],
					fileIdx:  1,
					fileOff:  sub[0],
				})
			}
			if run[1] > 0 {
				roundMemAdd = append(roundMemAdd, [2]uint64{run[0], run[0] + run[1]})
			}
			pos += run[1]
		}
		coveredMem = mergeIntervals(coveredMem, roundMemAdd)

		var roundDiskAdd [][2]uint64
		for _, run := range d.Disk.Runs {
			if run[0]+run[1] > d.Disk.Size || run[0]+run[1] < run[0] {
				return fmt.Errorf("round %d: disk run [%d, %d) exceeds size %d", plan[r].seq, run[0], run[1], d.Disk.Size)
			}
			for _, sub := range subtractCovered(run[0], run[1], coveredDisk) {
				segs = append(segs, writeSeg{
					rawStart: pos + (sub[0] - run[0]),
					length:   sub[1] - sub[0],
					fileIdx:  2,
					fileOff:  sub[0],
				})
			}
			if run[1] > 0 {
				roundDiskAdd = append(roundDiskAdd, [2]uint64{run[0], run[0] + run[1]})
			}
			pos += run[1]
		}
		coveredDisk = mergeIntervals(coveredDisk, roundDiskAdd)

		if pos != d.Blob.RawBytes {
			return fmt.Errorf("round %d: runs hold %d bytes, the blob %d", plan[r].seq, pos, d.Blob.RawBytes)
		}
		roundSegs[r] = segs
	}

	var batches []chainBatch
	for r, rp := range plan {
		d := rp.delta
		nFrames := len(d.Blob.Frames)
		var blobAt uint64
		startFrame, cnt := 0, 0
		var batchStart, batchBytes uint64
		flushBatch := func() {
			if cnt > 0 {
				batches = append(batches, chainBatch{
					roundIdx:   r,
					firstFrame: startFrame,
					count:      cnt,
					blobOff:    batchStart,
					length:     batchBytes,
				})
				cnt = 0
				batchBytes = 0
			}
		}
		for fi := 0; fi < nFrames; fi++ {
			flen := d.storedFrameLen(fi)
			if flen == 0 {
				return fmt.Errorf("round %d: frame %d has zero stored length", rp.seq, fi)
			}
			r0 := uint64(fi) * uint64(fastFrameBytes)
			r1 := r0 + uint64(fastFrameBytes)
			if r1 > d.Blob.RawBytes {
				r1 = d.Blob.RawBytes
			}
			if !frameTouchesSegs(roundSegs[r], r0, r1) {
				flushBatch()
				blobAt += flen
				continue
			}
			if cnt > 0 && batchBytes+flen > fastS3PartBytes {
				flushBatch()
			}
			if cnt == 0 {
				startFrame = fi
				batchStart = blobAt
			}
			cnt++
			batchBytes += flen
			blobAt += flen
		}
		flushBatch()
	}

	if len(batches) == 0 {
		return nil
	}

	workers := fastS3Workers
	if len(batches) < workers {
		workers = len(batches)
	}
	workCh := make(chan chainBatch, len(batches))
	for _, bt := range batches {
		workCh <- bt
	}
	close(workCh)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var errOnce sync.Once
	var firstErr error
	setErr := func(e error) {
		errOnce.Do(func() {
			firstErr = e
			cancel()
		})
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var zdec *zstd.Decoder
			if anyZstd {
				zdec = zstdDecPool.Get().(*zstd.Decoder)
				defer zstdDecPool.Put(zdec)
			}
			var sealedBuf []byte
			var openedBuf []byte
			var rawBuf []byte
			for bt := range workCh {
				if runCtx.Err() != nil {
					return
				}
				rp := plan[bt.roundIdx]
				d := rp.delta
				nFrames := len(d.Blob.Frames)
				zstdOn := isZstd[bt.roundIdx]
				segs := roundSegs[bt.roundIdx]
				err := b.fastGetRangeWithSigner(runCtx, signer, rp.blobKey, rp.blobOff+bt.blobOff, bt.length, func(rd io.Reader) error {
					for fi := bt.firstFrame; fi < bt.firstFrame+bt.count; fi++ {
						flen := int(d.storedFrameLen(fi))
						if cap(sealedBuf) < flen {
							sealedBuf = make([]byte, flen)
						} else {
							sealedBuf = sealedBuf[:flen]
						}
						if _, err := io.ReadFull(rd, sealedBuf); err != nil {
							if runCtx.Err() != nil {
								return runCtx.Err()
							}
							return retryableErr{fmt.Errorf("round %d: read frame %d: %w", rp.seq, fi, err)}
						}
						var stored []byte
						if rp.opener != nil {
							var err error
							openedBuf, err = rp.opener.open(openedBuf[:0], uint32(fi), sealedBuf)
							if err != nil {
								return fmt.Errorf("round %d: %w", rp.seq, err)
							}
							stored = openedBuf
						} else {
							stored = sealedBuf
						}
						if fastFrameHashHex(stored) != d.Blob.FrameHashes[fi] {
							return fmt.Errorf("round %d: frame %d does not match its hash", rp.seq, fi)
						}
						var raw []byte
						if zstdOn {
							var err error
							rawBuf, err = zdec.DecodeAll(stored, rawBuf[:0])
							if err != nil {
								return fmt.Errorf("round %d: frame %d zstd: %w", rp.seq, fi, err)
							}
							raw = rawBuf
						} else {
							raw = stored
						}
						wantRaw := uint64(fastFrameBytes)
						if fi == nFrames-1 {
							wantRaw = d.Blob.RawBytes - uint64(fi)*uint64(fastFrameBytes)
						}
						if uint64(len(raw)) != wantRaw {
							return fmt.Errorf("round %d: frame %d decoded to %d bytes, want %d", rp.seq, fi, len(raw), wantRaw)
						}
						if err := writeFrameToSegs(segs, files, uint64(fi)*uint64(fastFrameBytes), raw); err != nil {
							return fmt.Errorf("round %d: %w", rp.seq, err)
						}
					}
					return nil
				})
				if err != nil {
					setErr(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}
