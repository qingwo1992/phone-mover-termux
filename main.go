package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	encryption "github.com/qingwo1992/phone-mover-termux/internal/encryptcore"
)

type apiResponse struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type uploadTask struct {
	ID    any    `json:"id"`
	State int    `json:"state"`
	Error string `json:"error"`
}

type client struct {
	base   string
	user   string
	token  string
	http   *http.Client
	target string
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (c *client) jsonRequest(method, endpoint string, body any) (apiResponse, error) {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return apiResponse{}, err
		}
		payload = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, c.base+endpoint, payload)
	if err != nil {
		return apiResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return apiResponse{}, err
	}
	defer resp.Body.Close()
	var out apiResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return apiResponse{}, fmt.Errorf("HTTP %s: %w", resp.Status, err)
	}
	if resp.StatusCode >= 400 {
		return apiResponse{}, fmt.Errorf("HTTP %s: %s", resp.Status, out.Message)
	}
	return out, nil
}

func (c *client) login(password string) error {
	out, err := c.jsonRequest(http.MethodPost, "/api/auth/login", map[string]string{
		"username": c.user,
		"password": password,
	})
	if err != nil {
		return err
	}
	if out.Code != 200 {
		return fmt.Errorf("OpenList login rejected: %s", out.Message)
	}
	var data struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(out.Data, &data); err != nil {
		return err
	}
	if data.Token == "" {
		return errors.New("OpenList login returned an empty token")
	}
	c.token = data.Token
	return nil
}

func (c *client) upload(path, remotePath string, r io.Reader, size int64) error {
	req, err := http.NewRequest(http.MethodPut, c.base+"/api/fs/put", r)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Authorization", c.token)
	// OpenList expects slash-separated virtual paths. Escape each segment while
	// keeping separators intact, matching the existing Python mover behavior.
	parts := strings.Split(remotePath, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	req.Header.Set("File-Path", strings.Join(parts, "/"))
	req.Header.Set("As-Task", "true")
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out apiResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("upload HTTP %s: %w", resp.Status, err)
	}
	if resp.StatusCode >= 400 || out.Code != 200 {
		return fmt.Errorf("OpenList upload rejected: HTTP %s, %s", resp.Status, out.Message)
	}
	_ = path
	return nil
}

func (c *client) waitTask(remotePath, remoteName string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, endpoint := range []string{"/api/task/upload/undone", "/api/task/upload/done"} {
			out, err := c.jsonRequest(http.MethodGet, endpoint, nil)
			if err != nil {
				return err
			}
			var tasks []json.RawMessage
			if err := json.Unmarshal(out.Data, &tasks); err != nil {
				continue
			}
			for _, rawTask := range tasks {
				// The API task object is version-dependent, so match its JSON text
				// against the destination path before accepting a state.
				if !strings.Contains(string(rawTask), remotePath) && !strings.Contains(string(rawTask), remoteName) {
					continue
				}
				var task uploadTask
				if err := json.Unmarshal(rawTask, &task); err != nil {
					continue
				}
				if task.State == 2 {
					return nil
				}
				if task.State >= 4 && task.State <= 7 {
					return fmt.Errorf("OpenList upload task failed: %s", task.Error)
				}
			}
		}
		time.Sleep(5 * time.Second)
	}
	return errors.New("OpenList upload task timeout")
}

func (c *client) verify(remotePath string, plainSize int64) error {
	out, err := c.jsonRequest(http.MethodPost, "/api/fs/get", map[string]string{"path": remotePath, "password": ""})
	if err != nil {
		return err
	}
	if out.Code != 200 {
		return fmt.Errorf("remote file lookup failed: %s", out.Message)
	}
	var meta struct {
		Size   int64  `json:"size"`
		RawURL string `json:"raw_url"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal(out.Data, &meta); err != nil {
		return err
	}
	if meta.Size != plainSize+32 {
		return fmt.Errorf("remote size mismatch: got %d, want %d", meta.Size, plainSize+32)
	}
	downloadURL := meta.RawURL
	if downloadURL == "" {
		downloadURL = meta.URL
	}
	if downloadURL == "" {
		return errors.New("remote metadata did not provide a download URL")
	}
	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.token)
	req.Header.Set("Range", "bytes=0-31")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	header := make([]byte, 32)
	if _, err := io.ReadFull(resp.Body, header); err != nil {
		return err
	}
	if string(header[:6]) != "AECTR2" || header[6] != 2 {
		return errors.New("remote header is not AECTR2 version 2")
	}
	encodedSize := int64(0)
	for _, b := range header[24:32] {
		encodedSize = encodedSize<<8 | int64(b)
	}
	if encodedSize != plainSize {
		return fmt.Errorf("remote header plain size mismatch: got %d, want %d", encodedSize, plainSize)
	}
	return nil
}

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "upload" && os.Args[1] != "verify") {
		fmt.Fprintln(os.Stderr, "usage: phone-mover upload|verify ...")
		os.Exit(2)
	}
	command := os.Args[1]
	fs := flag.NewFlagSet(command, flag.ExitOnError)
	input := fs.String("input", "", "local file")
	base := fs.String("base-url", "", "OpenList base URL")
	username := fs.String("username", "", "OpenList username")
	passwordFile := fs.String("password-file", "", "file containing OpenList password")
	encryptionPasswordFile := fs.String("encryption-password-file", "", "file containing content encryption password")
	encryptionType := fs.String("encryption-type", "aesctr", "aesctr, chacha20, or rc4md5")
	remote := fs.String("remote-path", "", "remote destination path")
	wait := fs.Duration("task-timeout", 30*time.Minute, "upload task timeout")
	fs.Parse(os.Args[2:])
	usernameFile := fs.String("username-file", "", "file containing OpenList username")
	if *base == "" || (*username == "" && *usernameFile == "") || *passwordFile == "" || *remote == "" || (command == "upload" && (*input == "" || *encryptionPasswordFile == "")) {
		fs.Usage()
		os.Exit(2)
	}
	if *usernameFile != "" {
		*username, err = readSecret(*usernameFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	password, err := readSecret(*passwordFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	file, err := os.Open(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c := &client{base: strings.TrimRight(*base, "/"), user: *username, http: &http.Client{Timeout: 10 * time.Minute}}
	if err := c.login(password); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if command == "verify" {
		info, err := os.Stat(*input)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := c.verify(*remote, info.Size()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("remote_verified path=%s plain_bytes=%d encrypted_bytes=%d\n", *remote, info.Size(), info.Size()+32)
		return
	}
	encryptionPassword, err := readSecret(*encryptionPasswordFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc, err := encryption.NewLatestContentEncryptor(encryptionPassword, *encryptionType, info.Size())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stream, err := enc.EncryptReader(bufio.NewReader(file), 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := c.upload(filepath.Base(*input), *remote, stream, enc.Meta.CiphertextSize); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := c.waitTask(*remote, filepath.Base(*remote), *wait); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("uploaded_and_task_completed file=%s plain_bytes=%d encrypted_bytes=%d\n", *input, info.Size(), enc.Meta.CiphertextSize)
}
