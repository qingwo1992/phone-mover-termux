package direct139

import (
	"bytes"
	"context"
	"crypto/sha256" // #nosec G505 -- SHA-256 is the 139 upload digest.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	webVersion       = "7.14.0"
	webChannel       = "1000101"
	webClient        = "10701"
	webDeviceInfo    = "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||"
	webClientInfo    = "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||"
	webChannelSource = "10000034"
)

type baseResponse struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type routeResponse struct {
	baseResponse
	Data struct {
		RoutePolicyList []struct {
			ModName  string `json:"modName"`
			HttpsURL string `json:"httpsUrl"`
		} `json:"routePolicyList"`
	} `json:"data"`
}

type refreshResponse struct {
	XMLName xml.Name `xml:"root"`
	Return  string   `xml:"return"`
	Token   string   `xml:"token"`
	Desc    string   `xml:"desc"`
}

type partInfo struct {
	PartNumber      int64           `json:"partNumber"`
	PartSize        int64           `json:"partSize"`
	ParallelHashCtx parallelHashCtx `json:"parallelHashCtx"`
}

type parallelHashCtx struct {
	PartOffset int64 `json:"partOffset"`
}

type uploadPartInfo struct {
	PartNumber int64  `json:"partNumber"`
	UploadURL  string `json:"uploadUrl"`
}

type personalUploadResponse struct {
	baseResponse
	Data struct {
		FileID      string           `json:"fileId"`
		FileName    string           `json:"fileName"`
		PartInfos   []uploadPartInfo `json:"partInfos"`
		Exist       bool             `json:"exist"`
		RapidUpload bool             `json:"rapidUpload"`
		UploadID    string           `json:"uploadId"`
	} `json:"data"`
}

type uploadURLResponse struct {
	baseResponse
	Data struct {
		FileID    string           `json:"fileId"`
		UploadID  string           `json:"uploadId"`
		PartInfos []uploadPartInfo `json:"partInfos"`
	} `json:"data"`
}

type listResponse struct {
	baseResponse
	Data struct {
		Items          []File `json:"items"`
		NextPageCursor string `json:"nextPageCursor"`
	} `json:"data"`
}

// Upload sends the encrypted object to the 139 personal_new API. Content must
// contain exactly ContentSize bytes. The method creates the upload, streams
// each returned part URL in order, requests additional URLs in batches of 100,
// and calls /file/complete after all parts succeed.
func (c *Client) Upload(ctx context.Context, options UploadOptions) (UploadResult, error) {
	if c == nil {
		return UploadResult{}, ErrNilClient
	}
	if err := validateUploadOptions(options); err != nil {
		return UploadResult{}, err
	}
	if err := c.Initialize(ctx); err != nil {
		return UploadResult{}, err
	}

	partSize := options.PartSize
	if partSize == 0 {
		partSize = defaultPartSize(options.ContentSize)
	}
	if partSize <= 0 {
		return UploadResult{}, fmt.Errorf("direct139: part size must be positive")
	}
	parts := makePartInfos(options.ContentSize, partSize)
	first := parts
	if len(first) > MaxPartsPerRequest {
		first = first[:MaxPartsPerRequest]
	}

	createBody := map[string]any{
		"contentHash":          strings.ToUpper(options.ContentHash),
		"contentHashAlgorithm": "SHA256",
		"contentType":          "application/octet-stream",
		"parallelUpload":       false,
		"partInfos":            first,
		"size":                 options.ContentSize,
		"parentFileId":         options.ParentFileID,
		"name":                 options.Name,
		"type":                 "file",
		"fileRenameMode":       "auto_rename",
	}
	var created personalUploadResponse
	if err := c.personalPost(ctx, "/file/create", createBody, &created); err != nil {
		return UploadResult{}, err
	}
	result := UploadResult{
		FileID:       created.Data.FileID,
		FileName:     created.Data.FileName,
		UploadID:     created.Data.UploadID,
		AlreadyExist: created.Data.Exist,
	}
	progress := options.Progress
	if progress != nil {
		progress(UploadProgress{Phase: "creating", Parts: int64(len(parts)), TotalBytes: options.ContentSize})
	}
	if result.FileName == "" {
		result.FileName = options.Name
	}
	if created.Data.Exist || len(created.Data.PartInfos) == 0 {
		result.Completed = true
		return result, nil
	}

	if err := uploadParts(ctx, c.httpClient, options.Content, parts, created.Data.PartInfos, progress, options.ContentSize); err != nil {
		return UploadResult{}, err
	}
	for start := MaxPartsPerRequest; start < len(parts); start += MaxPartsPerRequest {
		end := start + MaxPartsPerRequest
		if end > len(parts) {
			end = len(parts)
		}
		body := map[string]any{
			"fileId":    created.Data.FileID,
			"uploadId":  created.Data.UploadID,
			"partInfos": parts[start:end],
			"commonAccountInfo": map[string]any{
				"account":     c.account,
				"accountType": 1,
			},
		}
		var more uploadURLResponse
		if err := c.personalPost(ctx, "/file/getUploadUrl", body, &more); err != nil {
			return UploadResult{}, err
		}
		if err := uploadParts(ctx, c.httpClient, options.Content, parts[start:end], more.Data.PartInfos, progress, options.ContentSize); err != nil {
			return UploadResult{}, err
		}
	}

	completeBody := map[string]any{
		"contentHash":          strings.ToUpper(options.ContentHash),
		"contentHashAlgorithm": "SHA256",
		"fileId":               created.Data.FileID,
		"uploadId":             created.Data.UploadID,
	}
	if err := c.personalPost(ctx, "/file/complete", completeBody, &baseResponse{}); err != nil {
		return UploadResult{}, err
	}
	result.Completed = true
	if progress != nil {
		progress(UploadProgress{Phase: "complete", Parts: int64(len(parts)), BytesUploaded: options.ContentSize, TotalBytes: options.ContentSize})
	}
	return result, nil
}

func validateUploadOptions(options UploadOptions) error {
	if options.ParentFileID == "" {
		return fmt.Errorf("direct139: parent file ID is required")
	}
	if options.Name == "" {
		return fmt.Errorf("direct139: file name is required")
	}
	if options.ContentSize < 0 {
		return fmt.Errorf("direct139: content size cannot be negative")
	}
	if options.ContentHash == "" {
		return fmt.Errorf("direct139: SHA-256 content hash is required")
	}
	if len(options.ContentHash) != sha256.Size*2 {
		return fmt.Errorf("direct139: SHA-256 content hash must be 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(options.ContentHash); err != nil {
		return fmt.Errorf("direct139: invalid SHA-256 content hash: %w", err)
	}
	if options.Content == nil {
		return fmt.Errorf("direct139: content reader is required")
	}
	return nil
}

func defaultPartSize(size int64) int64 {
	if size > 30*1024*1024*1024 {
		return LargePartSize
	}
	return DefaultPartSize
}

func makePartInfos(size, partSize int64) []partInfo {
	count := int64(1)
	if size > 0 {
		count = (size + partSize - 1) / partSize
	}
	parts := make([]partInfo, 0, count)
	for number := int64(1); number <= count; number++ {
		offset := (number - 1) * partSize
		currentSize := size - offset
		if currentSize < 0 {
			currentSize = 0
		}
		if currentSize > partSize {
			currentSize = partSize
		}
		parts = append(parts, partInfo{
			PartNumber: number,
			PartSize:   currentSize,
			ParallelHashCtx: parallelHashCtx{
				PartOffset: offset,
			},
		})
	}
	return parts
}

type countingReader struct {
	reader io.Reader
	count  int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.count += int64(n)
	return n, err
}

func uploadParts(ctx context.Context, httpClient *http.Client, content io.Reader, expected []partInfo, supplied []uploadPartInfo, progress ProgressFunc, totalBytes int64) error {
	if len(expected) != len(supplied) {
		return fmt.Errorf("direct139: 139 returned %d part URLs for %d parts", len(supplied), len(expected))
	}
	sort.Slice(supplied, func(i, j int) bool {
		return supplied[i].PartNumber < supplied[j].PartNumber
	})
	for index, suppliedPart := range supplied {
		want := expected[index]
		if suppliedPart.PartNumber != want.PartNumber {
			return fmt.Errorf("direct139: unexpected part number %d, wanted %d", suppliedPart.PartNumber, want.PartNumber)
		}
		if suppliedPart.UploadURL == "" {
			return fmt.Errorf("direct139: empty upload URL for part %d", suppliedPart.PartNumber)
		}
		if err := uploadPart(ctx, httpClient, content, want.PartSize, suppliedPart.UploadURL); err != nil {
			return fmt.Errorf("direct139: upload part %d: %w", suppliedPart.PartNumber, err)
		}
		if progress != nil {
			progress(UploadProgress{
				Phase:         "uploading",
				PartNumber:    want.PartNumber,
				BytesUploaded: want.ParallelHashCtx.PartOffset + want.PartSize,
				TotalBytes:    totalBytes,
			})
		}
	}
	return nil
}

func uploadPart(ctx context.Context, httpClient *http.Client, content io.Reader, size int64, uploadURL string) error {
	parsed, err := url.Parse(uploadURL)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" {
		return fmt.Errorf("upload URL must use HTTPS")
	}
	counted := &countingReader{reader: io.LimitReader(content, size)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, counted)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.FormatInt(size, 10))
	req.Header.Set("Origin", "https://yun.139.com")
	req.Header.Set("Referer", "https://yun.139.com/")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	if counted.count != size {
		return fmt.Errorf("content ended after %d bytes, wanted %d", counted.count, size)
	}
	return nil
}

// WaitForFile polls the personal file list until a file with the exact name
// appears below parentFileID. A successful /file/complete is usually visible
// immediately, but 139 can briefly lag before the list is updated.
func (c *Client) WaitForFile(ctx context.Context, parentFileID, name string, options PollOptions) (File, error) {
	if c == nil {
		return File{}, ErrNilClient
	}
	if parentFileID == "" || name == "" {
		return File{}, fmt.Errorf("direct139: parent file ID and file name are required")
	}
	if err := c.Initialize(ctx); err != nil {
		return File{}, err
	}
	interval := options.Interval
	if interval <= 0 {
		interval = time.Second
	}
	pollCtx := ctx
	var cancel context.CancelFunc
	if options.Timeout > 0 {
		pollCtx, cancel = context.WithTimeout(ctx, options.Timeout)
		defer cancel()
	}
	for {
		files, err := c.listFiles(pollCtx, parentFileID)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && options.Timeout > 0 {
				return File{}, fmt.Errorf("%w: %s", ErrPollTimeout, name)
			}
			return File{}, err
		}
		for _, file := range files {
			if file.Name == name {
				return file, nil
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-pollCtx.Done():
			if errors.Is(pollCtx.Err(), context.DeadlineExceeded) && options.Timeout > 0 {
				return File{}, fmt.Errorf("%w: %s", ErrPollTimeout, name)
			}
			return File{}, pollCtx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) listFiles(ctx context.Context, parentFileID string) ([]File, error) {
	body := map[string]any{
		"imageThumbnailStyleList": []string{"Small", "Large"},
		"orderBy":                 "updated_at",
		"orderDirection":          "DESC",
		"pageInfo": map[string]any{
			"pageCursor": "",
			"pageSize":   100,
		},
		"parentFileId": parentFileID,
	}
	var response listResponse
	if err := c.personalPost(ctx, "/file/list", body, &response); err != nil {
		return nil, err
	}
	return response.Data.Items, nil
}

// HashReader computes the SHA-256 digest and byte count of a seekable stream,
// then rewinds it. It is useful when encryption has already been written to a
// temporary file. Non-seekable encrypted streams should compute the digest as
// they are produced and pass the result directly to Upload.
func HashReader(reader io.ReadSeeker) (hash string, size int64, err error) {
	if reader == nil {
		return "", 0, fmt.Errorf("direct139: nil reader")
	}
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	digest := sha256.New() // #nosec G401 -- required by the 139 protocol.
	size, err = io.Copy(digest, reader)
	if err != nil {
		return "", 0, err
	}
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(digest.Sum(nil)), size, nil
}

func (c *Client) refreshToken(ctx context.Context) error {
	prefix, account, token, expiry, err := parseAuthorization(c.authorization)
	if err != nil {
		return err
	}
	c.account = account
	remaining := time.Until(expiry)
	if remaining > c.refreshBefore {
		return nil
	}
	if remaining <= 0 {
		return ErrAuthorizationExpired
	}

	requestBody := "<root><token>" + xmlEscape(token) + "</token><account>" + xmlEscape(account) + "</account><clienttype>656</clienttype></root>"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.refreshURL, strings.NewReader(requestBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/xml")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("direct139: token refresh returned HTTP status %s", resp.Status)
	}
	var refreshed refreshResponse
	if err := xml.NewDecoder(resp.Body).Decode(&refreshed); err != nil {
		return fmt.Errorf("direct139: token refresh response: %w", err)
	}
	if refreshed.Return != "0" || refreshed.Token == "" {
		return fmt.Errorf("direct139: token refresh rejected")
	}
	c.authorization = base64.StdEncoding.EncodeToString([]byte(prefix + ":" + account + ":" + refreshed.Token))
	return nil
}

func parseAuthorization(authorization string) (prefix, account, token string, expiry time.Time, err error) {
	decoded, decodeErr := base64.StdEncoding.DecodeString(authorization)
	if decodeErr != nil {
		err = fmt.Errorf("%w: base64 decode failed", ErrInvalidAuthorization)
		return
	}
	parts := strings.SplitN(string(decoded), ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		err = ErrInvalidAuthorization
		return
	}
	tokenParts := strings.Split(parts[2], "|")
	if len(tokenParts) < 4 {
		err = ErrInvalidAuthorization
		return
	}
	expiresAtMilliseconds, parseErr := strconv.ParseInt(tokenParts[3], 10, 64)
	if parseErr != nil {
		err = ErrInvalidAuthorization
		return
	}
	return parts[0], parts[1], parts[2], time.UnixMilli(expiresAtMilliseconds), nil
}

func xmlEscape(value string) string {
	var escaped bytes.Buffer
	_ = xml.EscapeText(&escaped, []byte(value))
	return escaped.String()
}

func (c *Client) discoverHost(ctx context.Context) error {
	body := map[string]any{
		"userInfo": map[string]any{
			"userType":    1,
			"accountType": 1,
			"accountName": c.account,
		},
		"modAddrType": 1,
	}
	var response routeResponse
	if err := c.signedJSONPost(ctx, c.routeURL, body, true, &response); err != nil {
		return err
	}
	for _, item := range response.Data.RoutePolicyList {
		if item.ModName == "personal" && item.HttpsURL != "" {
			c.host = trimTrailingSlash(item.HttpsURL)
			return nil
		}
	}
	return fmt.Errorf("direct139: route response did not include a personal cloud host")
}

func (c *Client) personalPost(ctx context.Context, pathname string, body any, response any) error {
	if c.host == "" {
		return fmt.Errorf("direct139: personal cloud host is not initialized")
	}
	return c.signedJSONPost(ctx, c.host+pathname, body, false, response)
}

func (c *Client) signedJSONPost(ctx context.Context, endpoint string, body any, routeRequest bool, response any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	randomValue, err := c.randomString(16)
	if err != nil {
		return err
	}
	timestamp := c.now().Format("2006-01-02 15:04:05")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Authorization", "Basic "+c.authorization)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CMS-DEVICE", "default")
	req.Header.Set("mcloud-channel", webChannel)
	req.Header.Set("mcloud-client", webClient)
	req.Header.Set("mcloud-sign", timestamp+","+randomValue+","+Sign(string(payload), timestamp, randomValue))
	req.Header.Set("mcloud-version", webVersion)
	req.Header.Set("Origin", "https://yun.139.com")
	req.Header.Set("Referer", "https://yun.139.com/w/")
	req.Header.Set("x-DeviceInfo", webDeviceInfo)
	req.Header.Set("x-huawei-channelSrc", webChannelSource)
	req.Header.Set("x-inner-ntwk", "2")
	req.Header.Set("x-m4c-caller", "PC")
	req.Header.Set("x-m4c-src", "10002")
	req.Header.Set("x-SvcType", "1")
	if routeRequest {
		req.Header.Set("Inner-Hcy-Router-Https", "1")
	} else {
		req.Header.Set("Caller", "web")
		req.Header.Set("Mcloud-Route", "001")
		req.Header.Set("X-Yun-Api-Version", "v1")
		req.Header.Set("X-Yun-App-Channel", webChannelSource)
		req.Header.Set("X-Yun-Channel-Source", webChannelSource)
		req.Header.Set("X-Yun-Client-Info", webClientInfo)
		req.Header.Set("X-Yun-Module-Type", "100")
		req.Header.Set("X-Yun-Svc-Type", "1")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("direct139: API returned HTTP status %s", resp.Status)
	}
	if response == nil {
		response = &baseResponse{}
	}
	if err := json.Unmarshal(responseBody, response); err != nil {
		return fmt.Errorf("direct139: API returned invalid JSON")
	}
	var base baseResponse
	if err := json.Unmarshal(responseBody, &base); err != nil {
		return fmt.Errorf("direct139: API returned invalid JSON")
	}
	if !base.Success {
		if base.Message == "" {
			return fmt.Errorf("direct139: API request failed")
		}
		return fmt.Errorf("direct139: API request failed: %s", base.Message)
	}
	return nil
}

func trimTrailingSlash(value string) string {
	return strings.TrimRight(strings.TrimSpace(value), "/")
}
