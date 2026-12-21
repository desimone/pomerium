// Package statemigrate performs one-way migration of mutable Pomerium Core
// state from legacy DataBroker backends (Pebble file and PostgreSQL) into
// statecas (SQLite WAL or shared object storage) without reviving signed-out
// sessions, revoked credentials, withdrawn consents, or spent refresh tokens.
package statemigrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/internal/mcp"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/storage/file"
	"github.com/pomerium/pomerium/pkg/storage/postgres"
	"github.com/pomerium/webauthn"
)

const tailscaleStateRecordType = "tailscale.com/ipn/state"

// Summary reports counts of migrated, fenced/tombstoned, and skipped records,
// plus explicit re-authentication / reconnect counts (B3) and warnings for
// DataBroker-stored configuration records.
type Summary struct {
	SessionsActive             int            `json:"sessions_active"`
	SessionsTombstoned         int            `json:"sessions_tombstoned"`
	UsersCopied                int            `json:"users_copied"`
	UnattachedUsersPreserved   int            `json:"unattached_users_preserved"`
	UsersRequireSignIn         int            `json:"users_require_sign_in"`
	ServiceAccountsActive      int            `json:"service_accounts_active"`
	ServiceAccountsRevoked     int            `json:"service_accounts_revoked"`
	DevicesCopied              int            `json:"devices_copied"`
	DevicesRevoked             int            `json:"devices_revoked"`
	SSHBindingsActive          int            `json:"ssh_bindings_active"`
	SSHBindingsRevoked         int            `json:"ssh_bindings_revoked"`
	MCPClientsCopied           int            `json:"mcp_clients_copied"`
	MCPConsentsCopied          int            `json:"mcp_consents_copied"`
	MCPRefreshActive           int            `json:"mcp_refresh_active"`
	MCPRefreshSpentOrRevoked   int            `json:"mcp_refresh_spent_or_revoked"`
	MCPUpstreamTokensCopied    int            `json:"mcp_upstream_tokens_copied"`
	MCPUpstreamTokensRevoked   int            `json:"mcp_upstream_tokens_revoked"`
	MCPClientsRequireReconnect int            `json:"mcp_clients_require_reconnect"`
	TailscaleStateCopied       int            `json:"tailscale_state_copied"`
	CustomRecordTypesExported  int            `json:"custom_record_types_exported"`
	SkippedByType              map[string]int `json:"skipped_by_type,omitempty"`
	ConfigRecordsFound         map[string]int `json:"config_records_found,omitempty"`
	Warnings                   []string       `json:"warnings,omitempty"`
}

// ImportOptions configures deployment metadata validated before any write
// during one-way import (S4 / B2, B6, B12).
type ImportOptions struct {
	Shards         int
	PrimaryKeyID   string
	SourceIdentity string
}

func (s *Summary) noteSkipped(recType string, n int) {
	if n <= 0 {
		return
	}
	if s.SkippedByType == nil {
		s.SkippedByType = make(map[string]int)
	}
	s.SkippedByType[recType] += n
}

// SanitizeSourceIdentity returns a credential-free source identifier containing
// only the backend type, host, and database name (for PostgreSQL) or clean path
// (for Pebble/file). User, password, and query parameters are never retained.
func SanitizeSourceIdentity(sourceType, sourceDSN string) string {
	st := strings.ToLower(strings.TrimSpace(sourceType))
	raw := strings.TrimSpace(sourceDSN)
	switch st {
	case "postgres", "postgresql":
		return sanitizePostgresSourceIdentity(raw)
	case "file", "pebble":
		if raw == "" {
			return "file:<empty>"
		}
		return "file:" + filepath.Clean(raw)
	default:
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				return fmt.Sprintf("%s:%s%s", st, u.Host, u.Path)
			}
			return st + ":<redacted>"
		}
		return st + ":" + raw
	}
}

func sanitizePostgresSourceIdentity(raw string) string {
	if raw == "" {
		return "postgres:<empty>"
	}
	cfg, err := pgconn.ParseConfig(raw)
	if err != nil || strings.TrimSpace(cfg.Host) == "" {
		return "postgres:<redacted>"
	}
	addr := cfg.Host
	if cfg.Port > 0 {
		addr = fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	}
	if cfg.Database != "" {
		return fmt.Sprintf("postgres:%s/%s", addr, cfg.Database)
	}
	return fmt.Sprintf("postgres:%s", addr)
}

func sanitizeSourceIdentityField(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "import:")
	for _, prefix := range []string{"postgres:", "postgresql:"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			rest := s[len(prefix):]
			if strings.Contains(rest, "://") || strings.Contains(rest, "@") || strings.Contains(rest, "?") || strings.Contains(rest, "password=") || strings.Contains(rest, "user=") {
				return sanitizePostgresSourceIdentity(rest)
			}
			return "postgres:" + rest
		}
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return SanitizeSourceIdentity(u.Scheme, s)
		}
		return "<redacted>"
	}
	return s
}

func sanitizePostgresError(err error, safeID, rawDSN string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	// Strip pgx's "`user=... database=...`" connection descriptor if present.
	for {
		start := strings.Index(msg, "`user=")
		if start < 0 {
			break
		}
		end := strings.Index(msg[start+1:], "`")
		if end < 0 {
			msg = msg[:start] + "<redacted>"
			break
		}
		msg = msg[:start] + "`" + safeID + "`" + msg[start+1+end+1:]
	}
	var secrets []string
	if rawDSN != "" {
		secrets = append(secrets, rawDSN)
	}
	if cfg, perr := pgconn.ParseConfig(rawDSN); perr == nil {
		if cfg.User != "" {
			secrets = append(secrets, cfg.User)
		}
		if cfg.Password != "" {
			secrets = append(secrets, cfg.Password)
		}
		for k, v := range cfg.RuntimeParams {
			if k != "" {
				secrets = append(secrets, k)
			}
			if v != "" {
				secrets = append(secrets, v)
			}
		}
	}
	if u, perr := url.Parse(rawDSN); perr == nil {
		if u.User != nil {
			if un := u.User.Username(); un != "" {
				secrets = append(secrets, un)
			}
			if pw, ok := u.User.Password(); ok && pw != "" {
				secrets = append(secrets, pw)
			}
		}
		if u.RawQuery != "" {
			secrets = append(secrets, u.RawQuery)
			for k, vals := range u.Query() {
				if k != "" {
					secrets = append(secrets, k)
				}
				for _, v := range vals {
					if v != "" {
						secrets = append(secrets, v)
					}
				}
			}
		}
	} else {
		// Unparseable URL may still embed user:pass@ or ?query; scrub everything
		// between "://" and "@" and everything after "?".
		if _, afterScheme, ok := strings.Cut(rawDSN, "://"); ok {
			if creds, _, hasAt := strings.Cut(afterScheme, "@"); hasAt && creds != "" {
				secrets = append(secrets, creds)
				if uPart, pPart, hasColon := strings.Cut(creds, ":"); hasColon {
					if uPart != "" {
						secrets = append(secrets, uPart)
					}
					if pPart != "" {
						secrets = append(secrets, pPart)
					}
				}
			}
		}
		if _, qPart, hasQ := strings.Cut(rawDSN, "?"); hasQ && qPart != "" {
			secrets = append(secrets, qPart)
			for pair := range strings.SplitSeq(qPart, "&") {
				k, v, _ := strings.Cut(pair, "=")
				if k != "" {
					secrets = append(secrets, k)
				}
				if v != "" {
					secrets = append(secrets, v)
				}
			}
		}
	}
	// Replace longest secrets first to avoid partial leftovers.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, sec := range secrets {
		if sec != "" {
			msg = strings.ReplaceAll(msg, sec, "<redacted>")
		}
	}
	return fmt.Errorf("statemigrate: legacy %s: %s", safeID, msg)
}

// oldestRecordModifiedAt returns the oldest non-zero ModifiedAt across recs.
// If no record carries a ModifiedAt timestamp, returns Unix epoch + 1s so
// imported directory data is never artificially treated as fresh.
func oldestRecordModifiedAt(recs []*databroker.Record) time.Time {
	var oldest time.Time
	for _, r := range recs {
		if r == nil || r.GetModifiedAt() == nil {
			continue
		}
		mt := r.GetModifiedAt().AsTime().UTC()
		if mt.IsZero() {
			continue
		}
		if oldest.IsZero() || mt.Before(oldest) {
			oldest = mt
		}
	}
	if oldest.IsZero() {
		return time.Unix(1, 0).UTC()
	}
	return oldest
}

// OpenLegacyBackendExisting opens a legacy DataBroker storage backend in
// existing-only mode (B2): refuses nonexistent Pebble directories, empty
// non-Pebble directories, and PostgreSQL databases lacking pomerium.records
// before creating any files or tables.
func OpenLegacyBackendExisting(ctx context.Context, backendType, dsn string) (storage.Backend, error) {
	switch strings.ToLower(strings.TrimSpace(backendType)) {
	case "file", "pebble":
		p := strings.TrimSpace(dsn)
		if p == "" {
			return nil, errors.New("statemigrate: legacy file/pebble path is required")
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("statemigrate: legacy pebble source %q not found: %w", p, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("statemigrate: legacy pebble source %q is not a directory", p)
		}
		// Require Pebble metadata (CURRENT or MANIFEST-*) so an empty or mistyped
		// directory can never silently initialize an empty database.
		hasPebble := false
		if _, err := os.Stat(filepath.Join(p, "CURRENT")); err == nil {
			hasPebble = true
		} else if matches, _ := filepath.Glob(filepath.Join(p, "MANIFEST-*")); len(matches) > 0 {
			hasPebble = true
		}
		if !hasPebble {
			return nil, fmt.Errorf("statemigrate: directory %q is not an initialized Pebble DataBroker database (missing CURRENT/MANIFEST)", p)
		}
		return file.New(noop.NewTracerProvider(), p), nil

	case "postgres", "postgresql":
		p := strings.TrimSpace(dsn)
		if p == "" {
			return nil, errors.New("statemigrate: legacy postgres DSN is required")
		}
		safeID := SanitizeSourceIdentity("postgres", p)
		conn, err := pgx.Connect(ctx, p)
		if err != nil {
			return nil, sanitizePostgresError(err, safeID, p)
		}
		var regclass *string
		err = conn.QueryRow(ctx, `SELECT to_regclass('pomerium.records')::text`).Scan(&regclass)
		_ = conn.Close(ctx)
		if err != nil {
			return nil, sanitizePostgresError(err, safeID, p)
		}
		if regclass == nil || *regclass == "" {
			return nil, fmt.Errorf("statemigrate: legacy %s is missing pomerium.records table", safeID)
		}
		return postgres.New(ctx, p), nil

	default:
		return nil, fmt.Errorf("statemigrate: unsupported legacy backend type %q (expected file or postgres)", backendType)
	}
}

// OpenLegacyBackend opens a legacy DataBroker storage backend ("file" for
// Pebble or "postgres" for PostgreSQL). Used for creating test fixtures;
// production migration uses OpenLegacyBackendExisting.
func OpenLegacyBackend(ctx context.Context, backendType, dsn string) (storage.Backend, error) {
	switch strings.ToLower(strings.TrimSpace(backendType)) {
	case "file", "pebble":
		if strings.TrimSpace(dsn) == "" {
			return nil, errors.New("statemigrate: legacy file/pebble path is required")
		}
		return file.New(noop.NewTracerProvider(), dsn), nil
	case "postgres", "postgresql":
		if strings.TrimSpace(dsn) == "" {
			return nil, errors.New("statemigrate: legacy postgres DSN is required")
		}
		return postgres.New(ctx, dsn), nil
	default:
		return nil, fmt.Errorf("statemigrate: unsupported legacy backend type %q (expected file or postgres)", backendType)
	}
}

func readAllLegacyRecords(ctx context.Context, legacy storage.Backend, recordType string) ([]*databroker.Record, error) {
	_, _, iter, err := legacy.SyncLatest(ctx, recordType, nil)
	if err != nil {
		return nil, fmt.Errorf("sync latest %s: %w", recordType, err)
	}
	var out []*databroker.Record
	for rec, rerr := range iter {
		if rerr != nil {
			return nil, fmt.Errorf("iterate %s: %w", recordType, rerr)
		}
		if rec == nil || rec.GetDeletedAt() != nil {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func isLegacyConfigRecordType(recType string) bool {
	return strings.HasPrefix(recType, "type.googleapis.com/pomerium.config.") ||
		strings.HasPrefix(recType, "pomerium.config.") ||
		recType == "type.googleapis.com/pomerium.dashboard.Settings" ||
		recType == "pomerium.io/Settings"
}

func isEphemeralFlowRecordType(recType string) bool {
	return strings.HasPrefix(recType, "type.googleapis.com/oauth21.AuthorizationRequest") ||
		strings.HasPrefix(recType, "type.googleapis.com/oauth21.PendingUpstreamAuth") ||
		strings.HasPrefix(recType, "type.googleapis.com/session.SessionBindingRequest") ||
		strings.HasPrefix(recType, "type.googleapis.com/session.StreamAccessRequest")
}

// ImportFromLegacy performs one-way migration from a legacy Pebble or
// PostgreSQL DataBroker backend into a fresh statecas target using rev's shard
// configuration.
func ImportFromLegacy(
	ctx context.Context,
	legacy storage.Backend,
	store statecas.Store,
	rev *statecas.RevocationList,
) (*Summary, error) {
	shards := 1
	if rev != nil {
		shards = rev.ShardCount()
	}
	var primaryKeyID string
	if enc, ok := store.(*statecas.EncryptedStore); ok {
		primaryKeyID = enc.PrimaryKeyID()
	}
	return ImportFromLegacyWithOptions(ctx, legacy, store, rev, ImportOptions{
		Shards:         shards,
		PrimaryKeyID:   primaryKeyID,
		SourceIdentity: "legacy-databroker",
	})
}

// ImportFromLegacyWithOptions copies active state from a legacy Pebble or
// PostgreSQL DataBroker backend into a FRESH statecas target (one-way).
//
// Invariants enforced (S4, S7 / B2, B3, B6, B8, B12):
//   - Validates deployment metadata (shard count, key ID, source identity),
//     fresh target, and decodability/convertibility of EVERY legacy record BEFORE
//     writing a single object to store.
//   - Refuses unconvertible records before the first write, reporting the
//     record type and count.
//   - Preserves unattached user.User records, nested $index.cidr indexes, and
//     native tailscale.com/ipn/state bytes.
//   - Never copies one rotating refresh secret into two independent owners;
//     reports users requiring browser sign-in and MCP clients requiring reconnect.
//   - Writes state/deployment.json (completion marker) LAST.
func ImportFromLegacyWithOptions(
	ctx context.Context,
	legacy storage.Backend,
	store statecas.Store,
	rev *statecas.RevocationList,
	opts ImportOptions,
) (*Summary, error) {
	if legacy == nil || store == nil || rev == nil {
		return nil, errors.New("statemigrate: legacy backend, statecas store, and revocation list are required")
	}
	if opts.Shards <= 0 {
		opts.Shards = rev.ShardCount()
	}
	if opts.Shards < 1 || opts.Shards > 64 {
		return nil, fmt.Errorf("statemigrate: invalid revocation shard count %d (must be 1..64)", opts.Shards)
	}
	if rev.ShardCount() != opts.Shards {
		return nil, fmt.Errorf("statemigrate: revocation list has %d shard(s), expected %d", rev.ShardCount(), opts.Shards)
	}
	if strings.TrimSpace(opts.SourceIdentity) == "" {
		return nil, errors.New("statemigrate: source identity is required")
	}
	if enc, ok := store.(*statecas.EncryptedStore); ok {
		if opts.PrimaryKeyID != "" && opts.PrimaryKeyID != enc.PrimaryKeyID() {
			return nil, fmt.Errorf("statemigrate: configured primary key ID %q does not match store key ID %q", opts.PrimaryKeyID, enc.PrimaryKeyID())
		}
		if opts.PrimaryKeyID == "" {
			opts.PrimaryKeyID = enc.PrimaryKeyID()
		}
	}

	// S4 (B2, B12): require a completely fresh target before any write.
	fresh, existingKey, err := statecas.IsTargetFresh(ctx, store)
	if err != nil {
		return nil, fmt.Errorf("check target state freshness: %w", err)
	}
	if !fresh {
		return nil, fmt.Errorf("%w: found existing object %q (import requires a fresh target)", statecas.ErrTargetNotFresh, existingKey)
	}

	types, err := legacy.ListTypes(ctx)
	if err != nil {
		return nil, fmt.Errorf("list legacy types: %w", err)
	}
	sort.Strings(types)

	userType := protoutil.GetTypeURL(new(user.User))
	sessionType := protoutil.GetTypeURL(new(session.Session))
	saType := protoutil.GetTypeURL(new(user.ServiceAccount))
	devTypeURL := protoutil.GetTypeURL(new(device.Type))
	devEnrollURL := protoutil.GetTypeURL(new(device.Enrollment))
	devCredURL := protoutil.GetTypeURL(new(device.Credential))
	devOwnerURL := protoutil.GetTypeURL(new(device.OwnerCredentialRecord))
	sshSessURL := protoutil.GetTypeURL(new(session.SessionBinding))
	sshIDURL := protoutil.GetTypeURL(new(session.IdentityBinding))
	mcpClientURL := protoutil.GetTypeURL(new(rfc7591v1.ClientRegistration))
	mcpUpClientURL := protoutil.GetTypeURL(new(oauth21proto.UpstreamOAuthClient))
	mcpConsentURL := protoutil.GetTypeURL(new(oauth21proto.MCPClientConsent))
	mcpRefreshURL := protoutil.GetTypeURL(new(oauth21proto.MCPRefreshToken))
	mcpUpTokURL := protoutil.GetTypeURL(new(oauth21proto.UpstreamMCPToken))

	// Pass 0 (S4, S7 / B8): read and validate EVERY record BEFORE writing a
	// single byte to target store. Refuse with record type + count on any
	// undecodable or unconvertible input.
	typeRecords := make(map[string][]*databroker.Record, len(types))
	usersByID := make(map[string]*user.User)
	customSnapshots := make(map[string]map[string]json.RawMessage)
	tailscaleBytes := make(map[string][]byte)

	userRecs, err := readAllLegacyRecords(ctx, legacy, userType)
	if err != nil {
		return nil, fmt.Errorf("read legacy users: %w", err)
	}
	var badUsers int
	var firstUserErr error
	for _, rec := range userRecs {
		u := new(user.User)
		if uerr := rec.GetData().UnmarshalTo(u); uerr != nil {
			badUsers++
			if firstUserErr == nil {
				firstUserErr = fmt.Errorf("%s/%s: %w", userType, rec.GetId(), uerr)
			}
			continue
		}
		usersByID[u.GetId()] = u
	}
	if badUsers > 0 {
		return nil, fmt.Errorf("statemigrate: refused import before first write: %d unconvertible record(s) of type %s (%w)", badUsers, userType, firstUserErr)
	}

	validateUnmarshal := func(recType string, recs []*databroker.Record, factory func() proto.Message) error {
		var bad int
		var firstErr error
		for _, rec := range recs {
			if err := rec.GetData().UnmarshalTo(factory()); err != nil {
				bad++
				if firstErr == nil {
					firstErr = fmt.Errorf("%s/%s: %w", recType, rec.GetId(), err)
				}
			}
		}
		if bad > 0 {
			return fmt.Errorf("statemigrate: refused import before first write: %d unconvertible record(s) of type %s (%w)", bad, recType, firstErr)
		}
		return nil
	}

	protoFactories := map[string]func() proto.Message{
		sessionType:    func() proto.Message { return new(session.Session) },
		saType:         func() proto.Message { return new(user.ServiceAccount) },
		devTypeURL:     func() proto.Message { return new(device.Type) },
		devEnrollURL:   func() proto.Message { return new(device.Enrollment) },
		devCredURL:     func() proto.Message { return new(device.Credential) },
		devOwnerURL:    func() proto.Message { return new(device.OwnerCredentialRecord) },
		sshSessURL:     func() proto.Message { return new(session.SessionBinding) },
		sshIDURL:       func() proto.Message { return new(session.IdentityBinding) },
		mcpClientURL:   func() proto.Message { return new(rfc7591v1.ClientRegistration) },
		mcpUpClientURL: func() proto.Message { return new(oauth21proto.UpstreamOAuthClient) },
		mcpConsentURL:  func() proto.Message { return new(oauth21proto.MCPClientConsent) },
		mcpRefreshURL:  func() proto.Message { return new(oauth21proto.MCPRefreshToken) },
		mcpUpTokURL:    func() proto.Message { return new(oauth21proto.UpstreamMCPToken) },
	}

	for _, recType := range types {
		if recType == userType {
			continue
		}
		recs, rerr := readAllLegacyRecords(ctx, legacy, recType)
		if rerr != nil {
			return nil, rerr
		}
		typeRecords[recType] = recs

		if factory, ok := protoFactories[recType]; ok {
			if err := validateUnmarshal(recType, recs, factory); err != nil {
				return nil, err
			}
			continue
		}
		switch {
		case recType == tailscaleStateRecordType:
			var bad int
			var firstErr error
			for _, rec := range recs {
				var bv wrapperspb.BytesValue
				if err := rec.GetData().UnmarshalTo(&bv); err != nil {
					bad++
					if firstErr == nil {
						firstErr = fmt.Errorf("%s/%s: %w", recType, rec.GetId(), err)
					}
					continue
				}
				if strings.TrimSpace(rec.GetId()) == "" || !strings.Contains(rec.GetId(), "/") {
					bad++
					if firstErr == nil {
						firstErr = fmt.Errorf("%s/%s: expected <hostname>/<state-key> ID", recType, rec.GetId())
					}
					continue
				}
				tailscaleBytes[rec.GetId()] = append([]byte(nil), bv.GetValue()...)
			}
			if bad > 0 {
				return nil, fmt.Errorf("statemigrate: refused import before first write: %d unconvertible record(s) of type %s (%w)", bad, recType, firstErr)
			}
		case isLegacyConfigRecordType(recType), isEphemeralFlowRecordType(recType):
			// Skipped with count/warning; never written.
		default:
			if len(recs) == 0 {
				continue
			}
			snap := make(map[string]json.RawMessage, len(recs))
			var bad int
			var firstErr error
			for _, rec := range recs {
				raw, merr := marshalLegacyDataJSON(rec.GetData())
				if merr != nil {
					bad++
					if firstErr == nil {
						firstErr = fmt.Errorf("%s/%s: %w", recType, rec.GetId(), merr)
					}
					continue
				}
				// Snapshot records must be JSON objects so Rego/index lookups decode cleanly.
				var obj map[string]any
				if uerr := json.Unmarshal(raw, &obj); uerr != nil || obj == nil {
					bad++
					if firstErr == nil {
						firstErr = fmt.Errorf("%s/%s: record payload is not a JSON object", recType, rec.GetId())
					}
					continue
				}
				snap[rec.GetId()] = raw
			}
			if bad > 0 {
				return nil, fmt.Errorf("statemigrate: refused import before first write: %d unconvertible record(s) of type %s (%w)", bad, recType, firstErr)
			}
			customSnapshots[recType] = snap
		}
	}

	// Pass 1: Bootstrap revocations and write validated records.
	if !rev.Ready() {
		if err := rev.Bootstrap(ctx); err != nil {
			return nil, fmt.Errorf("initialize statecas revocation list: %w", err)
		}
	}
	sessions, err := statecas.NewSessionCache(ctx, rev)
	if err != nil {
		return nil, fmt.Errorf("open session cache: %w", err)
	}
	saStore := &statecas.ServiceAccountStore{Store: store}
	deviceStore := statecas.NewDeviceStore(store, rev)
	sshStore := &statecas.SSHBindingStore{Store: store}
	recordStore := statecas.NewRecordSnapshotStore(store, rev)
	mcpStore := mcp.NewStateCASStorage(store, rev, "migrate", sessions, nil)

	now := time.Now().UTC()
	sum := &Summary{}
	sum.UsersCopied = len(usersByID)

	// Track sessions and browser refresh tokens so we never copy one rotating
	// secret into two independent owners (B3) and accurately report users and
	// MCP clients requiring re-authentication / reconnect.
	attachedUsers := make(map[string]bool)
	usersNeedSignIn := make(map[string]bool)
	browserRTToSession := make(map[string]string)

	// Process sessions first (before MCP refresh tokens) so browserRTToSession is populated.
	orderedTypes := make([]string, 0, len(types))
	for _, rt := range types {
		if rt == sessionType {
			orderedTypes = append(orderedTypes, rt)
		}
	}
	for _, rt := range types {
		if rt != userType && rt != sessionType {
			orderedTypes = append(orderedTypes, rt)
		}
	}

	for _, recType := range orderedTypes {
		recs := typeRecords[recType]

		switch {
		case recType == sessionType:
			for _, rec := range recs {
				s := new(session.Session)
				_ = rec.GetData().UnmarshalTo(s)
				if s.GetExpiresAt() != nil && !s.GetExpiresAt().AsTime().After(now) {
					sum.SessionsTombstoned++
					sum.noteSkipped(recType, 1)
					continue
				}
				var issuedAt time.Time
				if s.GetIssuedAt() != nil {
					issuedAt = s.GetIssuedAt().AsTime()
				}
				if rev.Check(s.GetId(), s.GetUserId(), "", "", issuedAt) != nil {
					sum.SessionsTombstoned++
					sum.noteSkipped(recType, 1)
					continue
				}
				u := usersByID[s.GetUserId()]
				if u == nil {
					u = &user.User{Id: s.GetUserId()}
				} else {
					attachedUsers[u.GetId()] = true
				}
				if err := sessions.Save(ctx, nil, &statecas.SessionView{
					Session: s,
					User:    u,
				}); err != nil {
					return nil, fmt.Errorf("import session %s: %w", s.GetId(), err)
				}
				sum.SessionsActive++
				if s.GetUserId() != "" {
					// B3: legacy browser session cookies carry old DataBroker
					// server/record versions and cannot match the new epoch, so
					// existing browser users must sign in again after cutover.
					usersNeedSignIn[s.GetUserId()] = true
				}
				if rt := s.GetOauthToken().GetRefreshToken(); rt != "" {
					browserRTToSession[rt] = s.GetId()
				}
			}

		case recType == saType:
			for _, rec := range recs {
				sa := new(user.ServiceAccount)
				_ = rec.GetData().UnmarshalTo(sa)
				if sa.Validate() != nil {
					sum.ServiceAccountsRevoked++
					sum.noteSkipped(recType, 1)
					continue
				}
				if err := saStore.Issue(ctx, sa); err != nil {
					return nil, fmt.Errorf("import service account %s: %w", sa.GetId(), err)
				}
				sum.ServiceAccountsActive++
			}

		case recType == devTypeURL:
			for _, rec := range recs {
				dt := new(device.Type)
				_ = rec.GetData().UnmarshalTo(dt)
				if err := deviceStore.PutDeviceType(ctx, dt); err != nil {
					return nil, err
				}
				sum.DevicesCopied++
			}

		case recType == devEnrollURL:
			for _, rec := range recs {
				enr := new(device.Enrollment)
				_ = rec.GetData().UnmarshalTo(enr)
				if err := deviceStore.PutDeviceEnrollment(ctx, enr); err != nil {
					return nil, err
				}
				sum.DevicesCopied++
			}

		case recType == devCredURL:
			for _, rec := range recs {
				cred := new(device.Credential)
				_ = rec.GetData().UnmarshalTo(cred)
				if err := deviceStore.PutDeviceCredential(ctx, cred); err != nil {
					return nil, err
				}
				if cred.GetUserId() != "" {
					if err := deviceStore.AddUserDeviceCredentialID(ctx, cred.GetUserId(), cred.GetId()); err != nil {
						return nil, err
					}
				}
				sum.DevicesCopied++
			}

		case recType == devOwnerURL:
			for _, rec := range recs {
				owner := new(device.OwnerCredentialRecord)
				_ = rec.GetData().UnmarshalTo(owner)
				if err := deviceStore.SetCredential(ctx, &webauthn.Credential{
					ID:        owner.GetId(),
					OwnerID:   owner.GetOwnerId(),
					PublicKey: owner.GetPublicKey(),
				}); err != nil && !errors.Is(err, statecas.ErrCredentialOwnerConflict) {
					return nil, err
				}
				sum.DevicesCopied++
			}

		case recType == sshSessURL:
			for _, rec := range recs {
				sb := new(session.SessionBinding)
				_ = rec.GetData().UnmarshalTo(sb)
				if err := sshStore.PutSessionBinding(ctx, rec.GetId(), sb); err != nil {
					return nil, err
				}
				sum.SSHBindingsActive++
			}

		case recType == sshIDURL:
			for _, rec := range recs {
				ib := new(session.IdentityBinding)
				_ = rec.GetData().UnmarshalTo(ib)
				if err := sshStore.PutIdentityBinding(ctx, rec.GetId(), ib); err != nil {
					return nil, err
				}
				sum.SSHBindingsActive++
			}

		case recType == mcpClientURL:
			for _, rec := range recs {
				c := new(rfc7591v1.ClientRegistration)
				_ = rec.GetData().UnmarshalTo(c)
				if err := mcpStore.PutClientWithID(ctx, rec.GetId(), c); err != nil {
					return nil, err
				}
				sum.MCPClientsCopied++
			}

		case recType == mcpUpClientURL:
			for _, rec := range recs {
				c := new(oauth21proto.UpstreamOAuthClient)
				_ = rec.GetData().UnmarshalTo(c)
				if err := mcpStore.PutUpstreamOAuthClient(ctx, c); err != nil {
					return nil, err
				}
				sum.MCPClientsCopied++
			}

		case recType == mcpConsentURL:
			for _, rec := range recs {
				c := new(oauth21proto.MCPClientConsent)
				_ = rec.GetData().UnmarshalTo(c)
				if err := mcpStore.PutMCPClientConsent(ctx, c.GetUserId(), c.GetRouteId(), c.GetClientId()); err != nil {
					return nil, err
				}
				sum.MCPConsentsCopied++
			}

		case recType == mcpRefreshURL:
			seenMCPUpRT := make(map[string]bool)
			for _, rec := range recs {
				tok := new(oauth21proto.MCPRefreshToken)
				_ = rec.GetData().UnmarshalTo(tok)
				if tok.GetRevoked() || (tok.GetExpiresAt() != nil && !tok.GetExpiresAt().AsTime().After(now)) {
					if err := mcpStore.PutSpentOrRevokedMCPRefreshToken(ctx, tok); err != nil {
						return nil, err
					}
					sum.MCPRefreshSpentOrRevoked++
					continue
				}
				// B3: Never copy one rotating refresh secret into two independent owners.
				if upRT := tok.GetUpstreamRefreshToken(); upRT != "" {
					if sid, sharedWithBrowser := browserRTToSession[upRT]; sharedWithBrowser {
						// Bind to the single browser session owner instead of duplicating the secret.
						tok.SessionId = sid
						tok.UpstreamRefreshToken = ""
					} else if seenMCPUpRT[upRT] {
						// A second MCP client shares the exact same rotating upstream RT:
						// do not duplicate it into a second owner; require reconnect.
						tok.Revoked = true
						tok.UpstreamRefreshToken = ""
						if err := mcpStore.PutSpentOrRevokedMCPRefreshToken(ctx, tok); err != nil {
							return nil, err
						}
						sum.MCPRefreshSpentOrRevoked++
						sum.MCPClientsRequireReconnect++
						continue
					} else {
						seenMCPUpRT[upRT] = true
					}
				} else if tok.GetSessionId() == "" {
					// Active token with neither source session nor upstream RT cannot refresh.
					tok.Revoked = true
					if err := mcpStore.PutSpentOrRevokedMCPRefreshToken(ctx, tok); err != nil {
						return nil, err
					}
					sum.MCPRefreshSpentOrRevoked++
					sum.MCPClientsRequireReconnect++
					continue
				}
				if err := mcpStore.PutMCPRefreshTokenInFamily(ctx, tok, tok.GetId(), 1); err != nil {
					return nil, err
				}
				sum.MCPRefreshActive++
			}

		case recType == mcpUpTokURL:
			for _, rec := range recs {
				tok := new(oauth21proto.UpstreamMCPToken)
				_ = rec.GetData().UnmarshalTo(tok)
				if tok.GetRefreshToken() == "" && tok.GetExpiresAt() != nil && !tok.GetExpiresAt().AsTime().After(now) {
					sum.MCPClientsRequireReconnect++
					sum.noteSkipped(recType, 1)
					continue
				}
				if err := mcpStore.PutUpstreamMCPToken(ctx, tok); err != nil {
					return nil, err
				}
				sum.MCPUpstreamTokensCopied++
			}

		case recType == tailscaleStateRecordType:
			for _, rec := range recs {
				bs := tailscaleBytes[rec.GetId()]
				if len(bs) == 0 {
					continue
				}
				key := "tailscale/" + rec.GetId() + ".enc"
				if _, err := store.PutIfNoneMatch(ctx, key, bs); err != nil {
					return nil, fmt.Errorf("import tailscale state %s: %w", rec.GetId(), err)
				}
				sum.TailscaleStateCopied++
			}

		case isLegacyConfigRecordType(recType):
			if len(recs) > 0 {
				if sum.ConfigRecordsFound == nil {
					sum.ConfigRecordsFound = make(map[string]int)
				}
				sum.ConfigRecordsFound[recType] += len(recs)
				sum.noteSkipped(recType, len(recs))
				sum.Warnings = append(sum.Warnings, fmt.Sprintf(
					"skipped %d legacy DataBroker configuration record(s) of type %s: DataBroker-stored config does not apply in databroker_storage_type=none mode; move these settings to operator-owned config files, environment variables, or Kubernetes resources",
					len(recs), recType,
				))
			}

		case isEphemeralFlowRecordType(recType):
			sum.noteSkipped(recType, len(recs))

		default:
			snap := customSnapshots[recType]
			if len(snap) > 0 {
				srcTime := oldestRecordModifiedAt(recs)
				if _, err := recordStore.Publish(ctx, recType, snap, "", srcTime); err != nil {
					return nil, fmt.Errorf("publish custom type %s: %w", recType, err)
				}
				sum.CustomRecordTypesExported++
			}
		}
	}

	// S7 (B8): preserve unattached user.User records in a dedicated snapshot so
	// users without an active browser session are never silently dropped.
	unattachedSnap := make(map[string]json.RawMessage)
	var unattachedRecs []*databroker.Record
	for _, rec := range userRecs {
		u := usersByID[rec.GetId()]
		if u == nil || attachedUsers[u.GetId()] {
			continue
		}
		raw, merr := protojson.Marshal(u)
		if merr != nil {
			return nil, fmt.Errorf("encode unattached user %s: %w", u.GetId(), merr)
		}
		unattachedSnap[u.GetId()] = raw
		unattachedRecs = append(unattachedRecs, rec)
	}
	if len(unattachedSnap) > 0 {
		if _, err := recordStore.Publish(ctx, userType, unattachedSnap, "", oldestRecordModifiedAt(unattachedRecs)); err != nil {
			return nil, fmt.Errorf("publish unattached users: %w", err)
		}
		sum.UnattachedUsersPreserved = len(unattachedSnap)
	}

	sum.UsersRequireSignIn = len(usersNeedSignIn)

	// S4 (B12): write the completion mark LAST so Core refuses to start on any
	// target where migration was interrupted before completion.
	if err := statecas.WriteDeploymentComplete(ctx, store, statecas.DeploymentState{
		Version:          1,
		Epoch:            rev.Epoch(),
		RevocationShards: opts.Shards,
		PrimaryKeyID:     opts.PrimaryKeyID,
		SourceIdentity:   sanitizeSourceIdentityField(opts.SourceIdentity),
		Completed:        true,
		CompletedAt:      now,
	}); err != nil {
		return nil, fmt.Errorf("write migration completion mark: %w", err)
	}

	return sum, nil
}

func marshalLegacyDataJSON(a *anypb.Any) (json.RawMessage, error) {
	if a == nil || len(a.GetValue()) == 0 {
		return nil, errors.New("empty record data")
	}
	if a.GetTypeUrl() == protoutil.GetTypeURL(new(structpb.Struct)) {
		st := new(structpb.Struct)
		if err := proto.Unmarshal(a.GetValue(), st); err != nil {
			return nil, err
		}
		return protojson.Marshal(st)
	}
	msg, err := a.UnmarshalNew()
	if err != nil {
		return nil, err
	}
	return protojson.Marshal(msg)
}
