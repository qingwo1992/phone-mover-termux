package direct139

import (
	"context"
	"fmt"
	"path"
	"strings"
)

type createFolderResponse struct {
	baseResponse
	Data struct {
		FileID   string `json:"fileId"`
		FileName string `json:"fileName"`
		Name     string `json:"name"`
	} `json:"data"`
}

// ResolvePath resolves a slash-separated path below the personal cloud root.
// Missing directory components are created. The returned parent ID and name
// can be passed directly to Upload. A path such as "encrypt/video.bin" maps
// to the 139 root, an "encrypt" folder, and the final file name.
func (c *Client) ResolvePath(ctx context.Context, remotePath string) (parentID, name string, err error) {
	if c == nil {
		return "", "", ErrNilClient
	}
	cleaned, err := cleanRemotePath(remotePath)
	if err != nil {
		return "", "", err
	}
	if err := c.Initialize(ctx); err != nil {
		return "", "", err
	}
	parts := strings.Split(cleaned, "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return "", "", fmt.Errorf("direct139: remote path has no file name")
	}
	parentID = "/"
	for _, directory := range parts[:len(parts)-1] {
		parentID, err = c.ensureFolder(ctx, parentID, directory)
		if err != nil {
			return "", "", err
		}
	}
	return parentID, parts[len(parts)-1], nil
}

func cleanRemotePath(remotePath string) (string, error) {
	remotePath = strings.TrimSpace(strings.ReplaceAll(remotePath, "\\", "/"))
	remotePath = strings.Trim(remotePath, "/")
	if remotePath == "" {
		return "", fmt.Errorf("direct139: remote path is required")
	}
	for _, part := range strings.Split(remotePath, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("direct139: invalid remote path component")
		}
	}
	cleaned := path.Clean("/" + remotePath)
	if cleaned == "/" || strings.HasPrefix(cleaned, "/../") || cleaned == "/.." {
		return "", fmt.Errorf("direct139: invalid remote path")
	}
	cleaned = strings.TrimPrefix(cleaned, "/")
	return cleaned, nil
}

func (c *Client) ensureFolder(ctx context.Context, parentID, name string) (string, error) {
	files, err := c.listFiles(ctx, parentID)
	if err != nil {
		return "", err
	}
	for _, file := range files {
		if file.Name == name && (file.Type == "folder" || file.Type == "directory") && file.FileID != "" {
			return file.FileID, nil
		}
	}

	body := map[string]any{
		"parentFileId":   parentID,
		"name":           name,
		"description":    "",
		"type":           "folder",
		"fileRenameMode": "force_rename",
	}
	var created createFolderResponse
	if err := c.personalPost(ctx, "/file/create", body, &created); err != nil {
		return "", err
	}
	if created.Data.FileID != "" {
		return created.Data.FileID, nil
	}
	// Some 139 responses omit the folder ID. Re-list and resolve the folder
	// by name instead of guessing an identifier.
	files, err = c.listFiles(ctx, parentID)
	if err != nil {
		return "", err
	}
	for _, file := range files {
		if file.Name == name && (file.Type == "folder" || file.Type == "directory") && file.FileID != "" {
			return file.FileID, nil
		}
	}
	return "", fmt.Errorf("direct139: created folder %q but no file ID was returned", name)
}
