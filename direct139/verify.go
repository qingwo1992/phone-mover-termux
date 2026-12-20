package direct139

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

type downloadURLResponse struct {
	baseResponse
	Data struct {
		URL       string `json:"url"`
		CDNURL    string `json:"cdnUrl"`
		CDNSwitch bool   `json:"cdnSwitch"`
	} `json:"data"`
}

// VerifyRemote checks the listed ciphertext size and reads only the 32-byte
// AECTR2 header from the remote object. It avoids downloading the full file.
func (c *Client) VerifyRemote(ctx context.Context, file File, plainSize int64) error {
	if c == nil {
		return ErrNilClient
	}
	if file.FileID == "" {
		return fmt.Errorf("direct139: remote file ID is required")
	}
	if plainSize < 0 {
		return fmt.Errorf("direct139: plain size cannot be negative")
	}
	wantCipherSize := plainSize + 32
	if file.Size != 0 && file.Size != wantCipherSize {
		return fmt.Errorf("direct139: remote size mismatch: got %d, want %d", file.Size, wantCipherSize)
	}
	if err := c.Initialize(ctx); err != nil {
		return err
	}
	var response downloadURLResponse
	if err := c.personalPost(ctx, "/file/getDownloadUrl", map[string]any{"fileId": file.FileID}, &response); err != nil {
		return err
	}
	downloadURL := response.Data.URL
	if response.Data.CDNSwitch && response.Data.CDNURL != "" {
		downloadURL = response.Data.CDNURL
	}
	if downloadURL == "" {
		downloadURL = response.Data.CDNURL
	}
	if downloadURL == "" {
		return fmt.Errorf("direct139: 139 returned no download URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", "bytes=0-31")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return fmt.Errorf("direct139: remote download returned HTTP status %s", resp.Status)
	}
	header := make([]byte, 32)
	if _, err := io.ReadFull(resp.Body, header); err != nil {
		return fmt.Errorf("direct139: remote header read failed: %w", err)
	}
	if string(header[:6]) != "AECTR2" || header[6] != 2 {
		return fmt.Errorf("direct139: remote header is not AECTR2 version 2")
	}
	encodedPlainSize := int64(binary.BigEndian.Uint64(header[24:32]))
	if encodedPlainSize != plainSize {
		return fmt.Errorf("direct139: remote header plain size mismatch: got %s, want %s", strconv.FormatInt(encodedPlainSize, 10), strconv.FormatInt(plainSize, 10))
	}
	return nil
}

