package statecas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	gcs "cloud.google.com/go/storage"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	gcblob "gocloud.dev/blob"
	"gocloud.dev/gcerrors"
	"google.golang.org/api/googleapi"

	"github.com/pomerium/pomerium/pkg/storage/blob/providers"
)

// BlobStore reuses the configured Go Cloud clients. Mutations use the native
// SDKs so that the version always comes from the conditional write itself.
type BlobStore struct {
	bucket     *gcblob.Bucket
	bucketName string
	prefix     string
	s3Client   *awss3.Client
	gcsBucket  *gcs.BucketHandle
	azure      *container.Client

	mutMu   sync.Mutex
	lastMut map[string]time.Time
}

// OpenBlob opens a bucket through Pomerium's providers.OpenBucket.
func OpenBlob(ctx context.Context, bucketURI, prefix string) (*BlobStore, error) {
	b, err := providers.OpenBucket(ctx, bucketURI)
	if err != nil {
		return nil, fmt.Errorf("statecas: open bucket: %w", err)
	}
	u, err := url.Parse(bucketURI)
	if err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("statecas: parse bucket URI: %w", err)
	}
	return NewBlobStore(b, u.Host, prefix), nil
}

// NewBlobStore wraps an already-opened *gocloud.dev/blob.Bucket.
func NewBlobStore(bucket *gcblob.Bucket, bucketName, prefix string) *BlobStore {
	bs := &BlobStore{
		bucket:     bucket,
		bucketName: bucketName,
		prefix:     strings.Trim(prefix, "/"),
		lastMut:    make(map[string]time.Time),
	}
	var client *gcs.Client
	if bucket.As(&client) {
		bs.gcsBucket = client.Bucket(bucketName)
	} else if !bucket.As(&bs.azure) {
		bucket.As(&bs.s3Client)
	}
	return bs
}

func (b *BlobStore) Close() error {
	return b.bucket.Close()
}

// MinMutationInterval reports the per-object write spacing required by hosted
// object stores (GCS and Cloudflare R2 enforce 1 mutation/sec per object key).
func (b *BlobStore) MinMutationInterval() time.Duration {
	return 1100 * time.Millisecond
}

func (b *BlobStore) recordMutation(fk string) {
	now := time.Now()
	b.mutMu.Lock()
	if b.lastMut == nil {
		b.lastMut = make(map[string]time.Time)
	}
	if len(b.lastMut) > 4096 {
		cutoff := now.Add(-10 * time.Second)
		for k, ts := range b.lastMut {
			if ts.Before(cutoff) {
				delete(b.lastMut, k)
			}
		}
	}
	b.lastMut[fk] = now
	b.mutMu.Unlock()
}

func (b *BlobStore) rateLimitDelay(fk string, attempt int) time.Duration {
	const minWait = 1050 * time.Millisecond
	delay := minWait << attempt
	b.mutMu.Lock()
	prev := b.lastMut[fk]
	b.mutMu.Unlock()
	if !prev.IsZero() {
		if rem := minWait - time.Since(prev); rem > delay {
			delay = rem
		}
	}
	return delay
}

func (b *BlobStore) fullKey(key string) string {
	key = strings.TrimPrefix(key, "/")
	if b.prefix == "" {
		return key
	}
	return b.prefix + "/" + key
}

func (b *BlobStore) stripPrefix(key string) string {
	if b.prefix == "" {
		return key
	}
	return strings.TrimPrefix(key, b.prefix+"/")
}

func (b *BlobStore) Get(ctx context.Context, key string) (*Object, error) {
	if b.s3Client != nil {
		out, err := b.s3Client.GetObject(ctx, &awss3.GetObjectInput{
			Bucket: aws.String(b.bucketName),
			Key:    aws.String(b.fullKey(key)),
		})
		if err != nil {
			return nil, mapBlobErr(err, false)
		}
		defer out.Body.Close()
		data, err := io.ReadAll(out.Body)
		if err != nil {
			return nil, mapBlobErr(err, false)
		}
		var mod time.Time
		if out.LastModified != nil {
			mod = *out.LastModified
		}
		return &Object{
			Key:          key,
			Version:      aws.ToString(out.ETag),
			Data:         data,
			LastModified: mod,
		}, nil
	}

	if b.gcsBucket != nil {
		return b.getGCS(ctx, key)
	}

	r, err := b.bucket.NewReader(ctx, b.fullKey(key), nil)
	if err != nil {
		return nil, mapBlobErr(err, false)
	}
	data, readErr := io.ReadAll(r)
	closeErr := r.Close()
	if readErr != nil {
		return nil, mapBlobErr(readErr, false)
	}
	if closeErr != nil {
		return nil, mapBlobErr(closeErr, false)
	}
	// A separate HEAD could pair this body with a later writer's version.
	obj := &Object{Key: key, Data: data, LastModified: r.ModTime()}
	var az blob.DownloadStreamResponse
	if r.As(&az) && az.ETag != nil {
		obj.Version = string(*az.ETag)
		return obj, nil
	}
	return nil, fmt.Errorf("statecas: read %q returned no version", key)
}

// getGCS reads the entire object and its generation atomically from a single
// GCS GET response. If the stream is interrupted or the generation rotates
// mid-read (so the body length does not match or SDK reopen hits 404/412 on
// the superseded generation), getGCS retries a fresh whole-object read and
// never returns a partial body or misclassifies the interruption as ErrNotFound.
func (b *BlobStore) getGCS(ctx context.Context, key string) (*Object, error) {
	fk := b.fullKey(key)
	var lastErr error
	for attempt := range 4 {
		r, err := b.gcsBucket.Object(fk).NewReader(ctx)
		if err != nil {
			mapped := mapBlobErr(err, false)
			// Only an initial open that finds no object is a genuine ErrNotFound.
			if errors.Is(mapped, ErrNotFound) && attempt == 0 {
				return nil, mapped
			}
			if errors.Is(mapped, ErrNotFound) {
				return nil, mapped
			}
			lastErr = mapped
			continue
		}
		data, readErr := io.ReadAll(r)
		closeErr := r.Close()
		if readErr != nil {
			// Object existed at open time; a mid-read error (including 404/412
			// when the SDK tries to reopen a superseded generation) is a
			// transient read inconsistency, never ErrNotFound.
			lastErr = fmt.Errorf("statecas: interrupted GCS read %q: %w", key, readErr)
			continue
		}
		if closeErr != nil {
			lastErr = fmt.Errorf("statecas: GCS reader close %q: %w", key, closeErr)
			continue
		}
		if r.Attrs.Generation <= 0 {
			lastErr = fmt.Errorf("statecas: read %q returned no generation", key)
			continue
		}
		if r.Attrs.Size >= 0 && int64(len(data)) != r.Attrs.Size {
			lastErr = fmt.Errorf("statecas: GCS read %q size mismatch: got %d bytes, expected %d", key, len(data), r.Attrs.Size)
			continue
		}
		return &Object{
			Key:          key,
			Version:      "gen:" + strconv.FormatInt(r.Attrs.Generation, 10),
			Data:         data,
			LastModified: r.Attrs.LastModified,
		}, nil
	}
	return nil, lastErr
}

func (b *BlobStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	if b.s3Client != nil {
		out, err := b.s3Client.HeadObject(ctx, &awss3.HeadObjectInput{
			Bucket: aws.String(b.bucketName),
			Key:    aws.String(b.fullKey(key)),
		})
		if err != nil {
			return "", time.Time{}, mapBlobErr(err, false)
		}
		var mod time.Time
		if out.LastModified != nil {
			mod = *out.LastModified
		}
		return aws.ToString(out.ETag), mod, nil
	}

	attrs, err := b.bucket.Attributes(ctx, b.fullKey(key))
	if err != nil {
		return "", time.Time{}, mapBlobErr(err, false)
	}
	if b.gcsBucket != nil {
		var g gcs.ObjectAttrs
		if !attrs.As(&g) || g.Generation <= 0 {
			return "", time.Time{}, fmt.Errorf("statecas: missing generation for %q", key)
		}
		return "gen:" + strconv.FormatInt(g.Generation, 10), attrs.ModTime, nil
	}
	return attrs.ETag, attrs.ModTime, nil
}

func (b *BlobStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	return b.put(ctx, key, "", data)
}

func (b *BlobStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if expectedVersion == "" {
		return "", ErrConflict
	}
	return b.put(ctx, key, expectedVersion, data)
}

func (b *BlobStore) put(ctx context.Context, key, version string, data []byte) (string, error) {
	fk := b.fullKey(key)
	ver, err := b.retryOnRateLimit(ctx, fk, func() (string, error) {
		switch {
		case b.s3Client != nil:
			in := &awss3.PutObjectInput{Bucket: aws.String(b.bucketName), Key: aws.String(fk), Body: bytes.NewReader(data)}
			if version == "" {
				in.IfNoneMatch = aws.String("*")
			} else {
				in.IfMatch = aws.String(version)
			}
			out, err := b.s3Client.PutObject(ctx, in, func(o *awss3.Options) {
				o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
			})
			if err != nil {
				return "", mapBlobErr(err, true)
			}
			if out.ETag == nil {
				return "", ErrAmbiguous
			}
			return *out.ETag, nil
		case b.gcsBucket != nil:
			obj, err := b.conditionalGCSObject(fk, version)
			if err != nil {
				return "", err
			}
			w := obj.NewWriter(ctx)
			w.ChunkSize = 0
			if _, err := w.Write(data); err != nil {
				_ = w.Close()
				return "", mapBlobErr(err, true)
			}
			if err := w.Close(); err != nil {
				return "", mapBlobErr(err, true)
			}
			if w.Attrs().Generation <= 0 {
				return "", ErrAmbiguous
			}
			return "gen:" + strconv.FormatInt(w.Attrs().Generation, 10), nil
		case b.azure != nil:
			out, err := b.azure.NewBlockBlobClient(fk).UploadBuffer(ctx, data, &blockblob.UploadBufferOptions{
				AccessConditions: azureConditions(version),
			})
			if err != nil {
				return "", mapBlobErr(err, true)
			}
			if out.ETag == nil {
				return "", ErrAmbiguous
			}
			return string(*out.ETag), nil
		default:
			return "", errors.New("statecas: unsupported bucket driver")
		}
	})
	if err == nil {
		b.recordMutation(fk)
	}
	return ver, err
}

func (b *BlobStore) conditionalGCSObject(key, version string) (*gcs.ObjectHandle, error) {
	obj := b.gcsBucket.Object(key)
	if version == "" {
		return obj.If(gcs.Conditions{DoesNotExist: true}), nil
	}
	gen, err := strconv.ParseInt(strings.TrimPrefix(version, "gen:"), 10, 64)
	if err != nil || gen <= 0 {
		return nil, ErrConflict
	}
	return obj.If(gcs.Conditions{GenerationMatch: gen}), nil
}

func azureConditions(version string) *blob.AccessConditions {
	var mod blob.ModifiedAccessConditions
	if version == "" {
		mod.IfNoneMatch = new(azcore.ETagAny)
	} else {
		mod.IfMatch = new(azcore.ETag(version))
	}
	return &blob.AccessConditions{ModifiedAccessConditions: &mod}
}

func (b *BlobStore) DeleteIfMatch(ctx context.Context, key, version string) error {
	if version == "" {
		return ErrConflict
	}
	fk := b.fullKey(key)
	_, err := b.retryOnRateLimit(ctx, fk, func() (string, error) {
		var err error
		switch {
		case b.s3Client != nil:
			_, err = b.s3Client.DeleteObject(ctx, &awss3.DeleteObjectInput{
				Bucket: aws.String(b.bucketName), Key: aws.String(fk), IfMatch: aws.String(version),
			})
		case b.gcsBucket != nil:
			obj, e := b.conditionalGCSObject(fk, version)
			if e != nil {
				return "", e
			}
			err = obj.Delete(ctx)
		case b.azure != nil:
			_, err = b.azure.NewBlobClient(fk).Delete(ctx, &blob.DeleteOptions{AccessConditions: azureConditions(version)})
		default:
			return "", errors.New("statecas: unsupported bucket driver")
		}
		return "", mapBlobErr(err, true)
	})
	if err == nil {
		b.recordMutation(fk)
	}
	return err
}

func (b *BlobStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error) {
	fullPrefix := b.fullKey(prefix)
	fullStartAfter := ""
	if startAfter != "" {
		fullStartAfter = b.fullKey(startAfter)
	}

	if b.s3Client != nil {
		in := &awss3.ListObjectsV2Input{
			Bucket: aws.String(b.bucketName),
			Prefix: aws.String(fullPrefix),
		}
		if fullStartAfter != "" {
			in.StartAfter = aws.String(fullStartAfter)
		}
		if limit > 0 {
			in.MaxKeys = aws.Int32(int32(limit))
		}
		var entries []ListEntry
		for {
			out, err := b.s3Client.ListObjectsV2(ctx, in)
			if err != nil {
				return nil, mapBlobErr(err, false)
			}
			for _, obj := range out.Contents {
				var mod time.Time
				if obj.LastModified != nil {
					mod = *obj.LastModified
				}
				entries = append(entries, ListEntry{
					Key:          b.stripPrefix(aws.ToString(obj.Key)),
					Version:      aws.ToString(obj.ETag),
					LastModified: mod,
				})
				if limit > 0 && len(entries) >= limit {
					return entries, nil
				}
			}
			if !aws.ToBool(out.IsTruncated) || out.NextContinuationToken == nil {
				break
			}
			in.ContinuationToken = out.NextContinuationToken
		}
		return entries, nil
	}

	iter := b.bucket.List(&gcblob.ListOptions{
		Prefix: fullPrefix,
	})
	var entries []ListEntry
	for {
		obj, err := iter.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, mapBlobErr(err, false)
		}
		if fullStartAfter != "" && obj.Key <= fullStartAfter {
			continue
		}
		var ver string
		var gcsAttrs gcs.ObjectAttrs
		var azItem container.BlobItem
		switch {
		case obj.As(&gcsAttrs) && gcsAttrs.Generation > 0:
			ver = "gen:" + strconv.FormatInt(gcsAttrs.Generation, 10)
		case obj.As(&azItem) && azItem.Properties != nil && azItem.Properties.ETag != nil:
			ver = string(*azItem.Properties.ETag)
			if ver != "" && !strings.HasPrefix(ver, "\"") {
				ver = "\"" + ver + "\""
			}
		}
		entries = append(entries, ListEntry{
			Key:          b.stripPrefix(obj.Key),
			Version:      ver,
			LastModified: obj.ModTime,
		})
		if limit > 0 && len(entries) >= limit {
			break
		}
	}
	return entries, nil
}

// mapBlobErr normalizes provider-specific conditional write errors across S3,
// GCS, Azure, and self-hosted S3-compatible stores.
func mapBlobErr(err error, conditionalWrite bool) error {
	if err == nil {
		return nil
	}
	var status int
	var awsErr *awshttp.ResponseError
	var googleErr *googleapi.Error
	var azureErr *azcore.ResponseError
	var apiErr smithy.APIError
	switch {
	case errors.As(err, &awsErr):
		status = awsErr.HTTPStatusCode()
	case errors.As(err, &googleErr):
		status = googleErr.Code
	case errors.As(err, &azureErr):
		status = azureErr.StatusCode
	case errors.Is(err, gcs.ErrObjectNotExist), gcerrors.Code(err) == gcerrors.NotFound:
		status = http.StatusNotFound
	case gcerrors.Code(err) == gcerrors.FailedPrecondition:
		status = http.StatusPreconditionFailed
	case errors.As(err, &apiErr):
		switch apiErr.ErrorCode() {
		case "NoSuchKey":
			status = http.StatusNotFound
		case "PreconditionFailed", "ConditionalRequestConflict":
			status = http.StatusPreconditionFailed
		}
	}
	switch status {
	case http.StatusNotFound:
		if !conditionalWrite {
			return fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		fallthrough
	case http.StatusConflict, http.StatusPreconditionFailed:
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	if isRateLimitedError(err) {
		return fmt.Errorf("%w: %w", ErrRateLimited, err)
	}
	if status >= 500 && conditionalWrite {
		return fmt.Errorf("%w: %w", ErrAmbiguous, err)
	}
	if conditionalWrite && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return fmt.Errorf("%w: %w", ErrAmbiguous, err)
	}
	return err
}

// isRateLimitedError reports HTTP 429 / SlowDown / TooManyRequests responses
// (common on GCS and Cloudflare R2 under per-object 1 write/s contention).
// Retrying conditional writes on 429 is strictly safe because If-None-Match
// and If-Match are idempotent preconditions.
func isRateLimitedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrRateLimited) {
		return true
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusTooManyRequests {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "SlowDown", "TooManyRequests", "RequestLimitExceeded", "Throttling":
			return true
		}
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) && gErr.Code == http.StatusTooManyRequests {
		return true
	}
	var azErr *azcore.ResponseError
	if errors.As(err, &azErr) && azErr.StatusCode == http.StatusTooManyRequests {
		return true
	}
	return false
}

type noRateLimitRetryCtxKey struct{}

func withNoRateLimitRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRateLimitRetryCtxKey{}, true)
}

func (b *BlobStore) retryOnRateLimit(ctx context.Context, fk string, fn func() (string, error)) (string, error) {
	noRetry, _ := ctx.Value(noRateLimitRetryCtxKey{}).(bool)
	for attempt := 0; ; attempt++ {
		ver, err := fn()
		if noRetry || attempt == 4 || !isRateLimitedError(err) {
			return ver, err
		}
		timer := time.NewTimer(b.rateLimitDelay(fk, attempt))
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}
