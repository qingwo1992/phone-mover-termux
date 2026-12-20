// Package direct139 provides the small direct-upload subset of 139 Yun's
// personal_new API used by phone-mover-termux.
//
// It deliberately has no dependency on OpenList. The caller supplies an
// already-encrypted stream because 139 requires the SHA-256 digest and size in
// the create request before it returns part upload URLs.
package direct139

import (
	"context"
	"io"
	"net/http"
	"time"
)

const (
	// DefaultRouteURL is the endpoint used by the 139 web client to discover
	// the personal cloud service host.
	DefaultRouteURL = "https://user-njs.yun.139.com/user/route/qryRoutePolicy"

	// DefaultRefreshURL refreshes an expiring personal-cloud auth token.
	DefaultRefreshURL = "https://aas.caiyun.feixin.10086.cn:443/tellin/authTokenRefresh.do"

	// DefaultAPIBase is used only when route discovery is explicitly disabled
	// with Config.PersonalCloudHost.
	DefaultAPIBase = "https://yun.139.com"

	// DefaultPartSize matches the 139 driver for files up to 30 GiB.
	DefaultPartSize int64 = 100 * 1024 * 1024

	// LargePartSize matches the 139 driver's part size above 30 GiB.
	LargePartSize int64 = 512 * 1024 * 1024

	// MaxPartsPerRequest is the number of part URLs returned by /file/create
	// and requested from /file/getUploadUrl in one batch.
	MaxPartsPerRequest = 100
)

// Config controls authentication, endpoint discovery, and transport details.
// Authorization must be the base64 value used after "Basic" by the 139 web
// client. It is never included in returned errors.
type Config struct {
	Authorization string

	// PersonalCloudHost skips route discovery when set. It is useful for a
	// caller that has already discovered and persisted the route host.
	PersonalCloudHost string

	// RouteURL and RefreshURL are injectable for tests and private gateways.
	// Empty values select DefaultRouteURL and DefaultRefreshURL.
	RouteURL   string
	RefreshURL string

	HTTPClient *http.Client

	// RefreshBefore controls when an auth token is refreshed. The source
	// driver uses fifteen days when this value is unset.
	RefreshBefore time.Duration

	// Now is injectable for deterministic tests. It defaults to time.Now.
	Now func() time.Time

	// RandomString is injectable for deterministic signing tests. It must
	// return a 16-character value when non-nil. The default uses crypto/rand.
	RandomString func(int) (string, error)
}

// Client performs direct personal-cloud operations.
type Client struct {
	httpClient     *http.Client
	routeURL       string
	refreshURL     string
	host           string
	authorization  string
	account        string
	refreshBefore  time.Duration
	now            func() time.Time
	randomString   func(int) (string, error)
}

// UploadOptions describes one encrypted object. ContentHash must be the
// lowercase or uppercase hexadecimal SHA-256 digest of the exact bytes read
// from Content. ContentSize must equal the number of bytes available from
// Content.
type UploadOptions struct {
	ParentFileID string
	Name         string
	ContentSize  int64
	ContentHash  string
	Content      io.Reader
	Progress     ProgressFunc

	// PartSize overrides the driver's adaptive default. It must be positive.
	PartSize int64
}

// UploadProgress reports the direct 139 upload state. BytesUploaded is an
// absolute count for the encrypted object, so callers can render a stable
// progress bar without seeing credentials or request details.
type UploadProgress struct {
	Phase          string
	PartNumber     int64
	Parts          int64
	BytesUploaded  int64
	TotalBytes     int64
}

// ProgressFunc receives best-effort progress notifications. The callback is
// invoked synchronously from the upload call and should return quickly.
type ProgressFunc func(UploadProgress)

// UploadResult contains the identifiers returned by 139 after creating and,
// when needed, completing the object.
type UploadResult struct {
	FileID       string
	FileName     string
	UploadID     string
	AlreadyExist bool
	Completed    bool
}

// File is the subset returned by /file/list that is useful for upload polling.
type File struct {
	FileID    string `json:"fileId"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Type      string `json:"type"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

// PollOptions controls WaitForFile. A zero interval uses one second. A zero
// timeout means the caller's context controls the wait.
type PollOptions struct {
	Interval time.Duration
	Timeout  time.Duration
}

// New constructs a direct 139 client. It does not contact the network. Call
// Initialize or the first Upload/WaitForFile call to refresh auth and discover
// the personal cloud host.
func New(cfg Config) (*Client, error) {
	if cfg.Authorization == "" {
		return nil, ErrMissingAuthorization
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Minute}
	}
	routeURL := cfg.RouteURL
	if routeURL == "" {
		routeURL = DefaultRouteURL
	}
	refreshURL := cfg.RefreshURL
	if refreshURL == "" {
		refreshURL = DefaultRefreshURL
	}
	refreshBefore := cfg.RefreshBefore
	if refreshBefore == 0 {
		refreshBefore = 15 * 24 * time.Hour
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	randomString := cfg.RandomString
	if randomString == nil {
		randomString = cryptoRandomString
	}

	c := &Client{
		httpClient:    httpClient,
		routeURL:      routeURL,
		refreshURL:    refreshURL,
		host:          trimTrailingSlash(cfg.PersonalCloudHost),
		authorization: cfg.Authorization,
		refreshBefore: refreshBefore,
		now:           now,
		randomString: randomString,
	}
	return c, nil
}

// Authorization returns the current base64 authorization value. The value may
// change after a successful token refresh.
func (c *Client) Authorization() string {
	if c == nil {
		return ""
	}
	return c.authorization
}

// Account returns the account extracted from the authorization token after
// Initialize has run.
func (c *Client) Account() string {
	if c == nil {
		return ""
	}
	return c.account
}

// PersonalCloudHost returns the route-discovered host after Initialize has
// run. It is empty before initialization when no host was configured.
func (c *Client) PersonalCloudHost() string {
	if c == nil {
		return ""
	}
	return c.host
}

// Initialize refreshes the authorization when it is close to expiry and then
// discovers the personal cloud host unless Config.PersonalCloudHost was set.
func (c *Client) Initialize(ctx context.Context) error {
	if c == nil {
		return ErrNilClient
	}
	if err := c.refreshToken(ctx); err != nil {
		return err
	}
	if c.host == "" {
		if err := c.discoverHost(ctx); err != nil {
			return err
		}
	}
	return nil
}
