package stored

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Scoped host writes (A106). A host's own role may read every sandbox's stored state but, once the deployment scopes
// host writes, write none of it: each write of a sandbox's objects goes with that sandbox's write grant, temporary
// credentials the controller minted with a session policy that allows writes under state/<team>/<id>/ of one bucket
// only, and sent only to the host that holds the sandbox. A wake's claim of the head and an owner's delete mark use a
// head write the controller presigned for that one head (HeadWrite), so no wake waits on the controller's credentials
// service.

// ErrNoGrant says the controller mints no write grants (it does not run them, or this connection has not been told
// they are on): writes keep the host's own credentials.
var ErrNoGrant = errors.New("stored: the controller mints no write grants")

// ErrWriteRefused is a write of a sandbox's stored state that S3 refused its credentials (403 AccessDenied): the host's
// own role, once host writes are scoped (A106), when the controller gave no grant for the sandbox (a controller that
// has not heard the host's sandboxes since it started, a lease that moved, an ended sandbox). It is never a lost race
// on the head ("the head kept changing"), never a newer epoch owning the sandbox (ErrFenced), and never a reason to
// end a sandbox: its caller tries the write again later, and a sandbox's own end leaves its head to the controller.
var ErrWriteRefused = errors.New("stored: S3 refused the write's credentials")

// writeRefusedf is an ErrWriteRefused that says which write.
func writeRefusedf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrWriteRefused, fmt.Sprintf(format, args...))
}

// grantMargin is how long before its end a grant is no longer used: an upload that starts with less could outlive it.
// Below the controller's reuse margin (20 minutes), so a grant the controller hands back is always usable here.
const grantMargin = 15 * time.Minute

// WriteGrant is the controller's grant to write one sandbox's stored state in one bucket: temporary AWS credentials
// whose session policy allows writes under state/<Team>/<ID>/ of Bucket only. It is never logged or written to disk.
type WriteGrant struct {
	Bucket          string
	Team            string
	ID              string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time
	// Read says the grant also reads the sandbox's objects and lists its prefix (A128).
	Read bool
}

// Usable says the grant still has grantMargin of its life left at now, and names r's objects in bucket.
func (g WriteGrant) Usable(bucket string, r Ref, now time.Time) bool {
	return g.AccessKeyID != "" && g.SecretAccessKey != "" && g.SessionToken != "" && g.Bucket == bucket &&
		g.Team == r.Team && g.ID == r.ID && now.Add(grantMargin).Before(g.Expires)
}

// env is the grant as blink-store's credential environment.
func (g WriteGrant) env() []string {
	return []string{
		"AWS_ACCESS_KEY_ID=" + g.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY=" + g.SecretAccessKey,
		"AWS_SESSION_TOKEN=" + g.SessionToken,
	}
}

func (g WriteGrant) creds() s3Creds {
	return s3Creds{accessKey: g.AccessKeyID, secretKey: g.SecretAccessKey, sessionToken: g.SessionToken}
}

// HeadWrite is a PUT of one sandbox's head that the controller presigned (wake-stored, delete): it can write that one
// object of that one bucket until Expires, and nothing else. The head's conditional write (If-Match, If-None-Match)
// rides it unsigned, as S3 allows for a presigned request.
type HeadWrite struct {
	Bucket  string
	Team    string
	ID      string
	URL     string
	Expires time.Time
}

type headWriteKey struct{}

type writeEpochKey struct{}

// WithWriteEpoch names the epoch the writes made under ctx are for (a wake's, before its keys are taken): a write grant
// asked for under ctx names it, so a wake whose message carried no presigned head write can still claim the head.
func WithWriteEpoch(ctx context.Context, epoch int64) context.Context {
	return context.WithValue(ctx, writeEpochKey{}, epoch)
}

// WriteEpochOf is the epoch WithWriteEpoch gave ctx, or 0.
func WriteEpochOf(ctx context.Context) int64 {
	e, _ := ctx.Value(writeEpochKey{}).(int64)
	return e
}

// WithHeadWrite gives the head writes made under ctx (a wake's claim, an owner's delete mark) the controller's
// presigned head write for hw's sandbox.
func WithHeadWrite(ctx context.Context, hw HeadWrite) context.Context {
	return context.WithValue(ctx, headWriteKey{}, hw)
}

// headWriteFor is ctx's presigned head write for r's head in bucket, while it lasts.
func headWriteFor(ctx context.Context, bucket string, r Ref, now time.Time) (HeadWrite, bool) {
	hw, ok := ctx.Value(headWriteKey{}).(HeadWrite)
	if !ok || hw.URL == "" || hw.Bucket != bucket || hw.Team != r.Team || hw.ID != r.ID || !now.Before(hw.Expires) {
		return HeadWrite{}, false
	}
	return hw, true
}

// CheckHeadWriteURL checks that a presigned head write names r's head in bucket over HTTPS, and nothing else: the
// controller signs it, so this only refuses a message that does not match the wake or delete it rides.
func CheckHeadWriteURL(raw, bucket string, r Ref) error {
	u, err := url.Parse(raw)
	if err != nil {
		// Never the parse error: it quotes the URL, signature and session token included.
		return errors.New("head write url: does not parse")
	}
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		return errors.New("head write url: not a plain https url")
	}
	want := headObjectKey(r)
	switch {
	case strings.HasPrefix(u.Host, bucket+".s3.") && strings.HasSuffix(u.Host, ".amazonaws.com") && u.EscapedPath() == "/"+encodeS3Path(want):
	case strings.HasPrefix(u.Host, "s3.") && strings.HasSuffix(u.Host, ".amazonaws.com") && u.EscapedPath() == "/"+bucket+"/"+encodeS3Path(want):
	default:
		return fmt.Errorf("head write url: does not name %s in %s", want, bucket)
	}
	q := u.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || q.Get("X-Amz-Signature") == "" || q.Get("X-Amz-Credential") == "" {
		return errors.New("head write url: not a SigV4 presigned url")
	}
	return nil
}

// writeEnv is the credential environment for a blink-store write of r's objects: its grant's, or the host's own
// (Env, or the daemon's environment when Env is nil) when the controller mints none.
func (b *BlinkStore) writeEnv(ctx context.Context, r Ref) ([]string, error) {
	if g, ok := b.grantFor(ctx, r); ok {
		return g.env(), nil
	}
	if b.Env == nil {
		return nil, nil
	}
	return b.Env(ctx)
}

// writeCreds is writeEnv for the native S3 client.
func (b *BlinkStore) writeCreds(ctx context.Context, r Ref) (s3Creds, error) {
	if g, ok := b.grantFor(ctx, r); ok {
		return g.creds(), nil
	}
	return b.s3Creds(ctx)
}

// grantFor is r's write grant in this bucket, when the controller mints grants. One it cannot give now (a timeout, a
// refusal) leaves the host's own credentials, which a deployment that scopes host writes refuses: the write fails as
// it would have, and is tried again by its caller.
func (b *BlinkStore) grantFor(ctx context.Context, r Ref) (WriteGrant, bool) {
	if b.Grants == nil {
		return WriteGrant{}, false
	}
	g, err := b.Grants(ctx, b.Bucket, r)
	switch {
	case err == nil && g.Usable(b.Bucket, r, time.Now()):
		return g, true
	case err == nil:
		log.Printf("stored %s: write grant for %s does not match or has ended; writing with the host's credentials", r.ID, b.Bucket)
	case !errors.Is(err, ErrNoGrant):
		log.Printf("stored %s: no write grant for %s (%v); writing with the host's credentials", r.ID, b.Bucket, err)
	}
	return WriteGrant{}, false
}

// presignedPutHead writes head h of r through the controller's presigned head write, only if it still holds etag (""
// only if it has none): true when written, false when the precondition failed.
func (b *BlinkStore) presignedPutHead(ctx context.Context, hw HeadWrite, r Ref, h Head, etag string) (bool, error) {
	body, err := json.Marshal(h)
	if err != nil {
		return false, err
	}
	var written bool
	err = s3DoRetry(ctx, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, hw.URL, bytes.NewReader(body))
		if err != nil {
			return errors.New("s3 presigned PUT: the head write url does not parse")
		}
		req.ContentLength = int64(len(body))
		if etag == "" {
			req.Header.Set("If-None-Match", "*")
		} else {
			req.Header.Set("If-Match", etag)
		}
		resp, err := b.httpClient().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return retryableErr{redactURLError(err)}
		}
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		switch {
		case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
			written = true
			return nil
		case resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict:
			written = false
			return nil
		case isRetryableStatus(resp.StatusCode):
			return retryableErr{fmt.Errorf("s3 presigned PUT %s: HTTP %d", headObjectKey(r), resp.StatusCode)}
		default:
			return fmt.Errorf("s3 presigned PUT %s: HTTP %d: %s", headObjectKey(r), resp.StatusCode, s3ErrorCode(msg))
		}
	})
	if err != nil {
		return false, err
	}
	return written, nil
}

// redactURLError is err without the URL a transport error quotes (*url.Error prints it whole): a presigned URL's query
// carries its signature and session token, which never reach a log.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("presigned head write %s: %w", strings.ToLower(ue.Op), ue.Err)
	}
	return err
}

// s3ErrorCode is the <Code> of an S3 error body ("" when it has none): never the message, which may echo a URL.
func s3ErrorCode(body []byte) string {
	s := string(body)
	i := strings.Index(s, "<Code>")
	if i < 0 {
		return ""
	}
	s = s[i+len("<Code>"):]
	if j := strings.Index(s, "</Code>"); j >= 0 {
		return s[:j]
	}
	return ""
}

// HeadWriteOf is the presigned head write ctx carries, if any (tests, logs).
func HeadWriteOf(ctx context.Context) (HeadWrite, bool) {
	hw, ok := ctx.Value(headWriteKey{}).(HeadWrite)
	return hw, ok
}
