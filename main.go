package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/qingwo1992/phone-mover-termux/direct139"
	encryption "github.com/qingwo1992/phone-mover-termux/internal/encryptcore"
)

type storageConfig struct {
	Authorization     string `json:"authorization"`
	PersonalCloudHost string `json:"personal_cloud_host"`
	PersonalCloudURL  string `json:"personalCloudHost"`
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimRight(string(b), "\r\n")
	if value == "" {
		return "", fmt.Errorf("secret file %q is empty", path)
	}
	return value, nil
}

func readCredentials(authorizationFile, storageConfigFile string) (authValue, host string, err error) {
	if authorizationFile != "" && storageConfigFile != "" {
		return "", "", fmt.Errorf("--authorization-file and --storage-config are mutually exclusive")
	}
	if authorizationFile != "" {
		authValue, err = readSecret(authorizationFile)
		authValue = strings.TrimSpace(authValue)
		if err == nil && authValue == "" {
			err = fmt.Errorf("secret file %q is empty", authorizationFile)
		}
		return authValue, "", err
	}
	if storageConfigFile == "" {
		return "", "", fmt.Errorf("one of --authorization-file or --storage-config is required")
	}
	b, err := os.ReadFile(storageConfigFile)
	if err != nil {
		return "", "", err
	}
	var config storageConfig
	if err := json.Unmarshal(b, &config); err != nil {
		return "", "", fmt.Errorf("read storage config: %w", err)
	}
	config.Authorization = strings.TrimSpace(config.Authorization)
	if config.Authorization == "" {
		return "", "", fmt.Errorf("storage config %q has no authorization", storageConfigFile)
	}
	host = strings.TrimSpace(config.PersonalCloudHost)
	if host == "" {
		host = strings.TrimSpace(config.PersonalCloudURL)
	}
	return config.Authorization, host, nil
}

// writeSecretAtomically updates a credential file without exposing its value
// in output or leaving a partially written replacement after an interruption.
func writeSecretAtomically(path, value string) error {
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, ".phone-mover-secret-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.WriteString(temporary, value+"\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func updateStorageConfigAuthorization(path, authorization string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var config map[string]any
	if err := json.Unmarshal(b, &config); err != nil {
		return fmt.Errorf("read storage config: %w", err)
	}
	config["authorization"] = authorization
	updated, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("write storage config: %w", err)
	}
	return writeSecretAtomically(path, string(updated))
}

func persistAuthorization(path, storageConfigPath, previous, current string) error {
	if current == "" || current == previous {
		return nil
	}
	if path != "" {
		return writeSecretAtomically(path, current)
	}
	if storageConfigPath != "" {
		return updateStorageConfigAuthorization(storageConfigPath, current)
	}
	return nil
}

func printUploadProgress(progress direct139.UploadProgress) {
	if progress.TotalBytes > 0 && progress.PartNumber > 0 && progress.Parts > 0 {
		fmt.Fprintf(
			os.Stderr,
			"status=upload phase=%s part=%d/%d bytes=%d/%d\n",
			progress.Phase,
			progress.PartNumber,
			progress.Parts,
			progress.BytesUploaded,
			progress.TotalBytes,
		)
		return
	}
	if progress.TotalBytes > 0 && progress.PartNumber > 0 {
		fmt.Fprintf(
			os.Stderr,
			"status=upload phase=%s part=%d bytes=%d/%d\n",
			progress.Phase,
			progress.PartNumber,
			progress.BytesUploaded,
			progress.TotalBytes,
		)
		return
	}
	fmt.Fprintf(os.Stderr, "status=upload phase=%s\n", progress.Phase)
}

// termuxHTTPClient uses explicit public DNS resolvers because some Android
// Termux installations have no /etc/resolv.conf and Go then tries the unusable
// loopback resolver at [::1]:53. The resolver list can be overridden with the
// comma-separated PHONE_MOVER_DNS environment variable.
func termuxHTTPClient() (*http.Client, error) {
	servers, err := configuredDNSServers()
	if err != nil {
		return nil, err
	}
	var nextDNSServer uint32
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialDNSServer(ctx, network, servers, &nextDNSServer)
		},
	}
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("http.DefaultTransport is not an *http.Transport")
	}
	transport := baseTransport.Clone()
	// Clone initializes bundled HTTP/2 before returning. Its dialer does not
	// inherit Transport.DialContext, so keep this client on HTTP/1.1 where every
	// connection uses the resolver above.
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	if transport.TLSClientConfig != nil {
		transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Resolver: resolver}
	transport.DialContext = dialer.DialContext
	return &http.Client{Transport: transport, Timeout: 10 * time.Minute}, nil
}

func configuredDNSServers() ([]string, error) {
	value := strings.TrimSpace(os.Getenv("PHONE_MOVER_DNS"))
	if value == "" {
		value = "223.5.5.5,8.8.8.8"
	}
	servers := make([]string, 0, 2)
	invalid := make([]string, 0)
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		host, port, err := net.SplitHostPort(item)
		if err != nil {
			if strings.HasPrefix(item, "[") && strings.HasSuffix(item, "]") {
				host = strings.TrimSuffix(strings.TrimPrefix(item, "["), "]")
				port = "53"
			} else if net.ParseIP(item) != nil {
				host = item
				port = "53"
			} else {
				invalid = append(invalid, item)
				continue
			}
		}
		if net.ParseIP(host) == nil {
			invalid = append(invalid, item)
			continue
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			invalid = append(invalid, item)
			continue
		}
		servers = append(servers, net.JoinHostPort(host, strconv.Itoa(portNumber)))
	}
	if len(invalid) > 0 {
		return nil, fmt.Errorf("PHONE_MOVER_DNS accepts literal IP addresses with optional ports, invalid entry %q", invalid[0])
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("PHONE_MOVER_DNS has no DNS servers")
	}
	return servers, nil
}

func dialDNSServer(ctx context.Context, network string, servers []string, next *uint32) (net.Conn, error) {
	if len(servers) == 0 {
		return nil, fmt.Errorf("no DNS servers configured")
	}
	var lastErr error
	start := int(atomic.AddUint32(next, 1)-1) % len(servers)
	for offset := range servers {
		server := servers[(start+offset)%len(servers)]
		connection, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, server)
		if err == nil {
			return connection, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fail(fs *flag.FlagSet, err error) {
	fmt.Fprintln(os.Stderr, err)
	fs.Usage()
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 || os.Args[1] != "upload" {
		fmt.Fprintln(os.Stderr, "usage: phone-mover upload [flags]")
		os.Exit(2)
	}

	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	input := fs.String("input", "", "local plaintext file")
	authorizationFile := fs.String("authorization-file", "", "file containing the 139 Basic authorization value")
	storageConfigFile := fs.String("storage-config", "", "JSON file containing authorization and optional personal_cloud_host")
	personalCloudHost := fs.String("personal-cloud-host", "", "optional 139 personal cloud API host")
	remotePath := fs.String("remote-path", "", "destination path below the 139 personal cloud root")
	encryptionPasswordFile := fs.String("encryption-password-file", "", "file containing the content encryption password")
	encryptionType := fs.String("encryption-type", "aesctr", "aesctr, chacha20, or rc4md5")
	partSize := fs.Int64("part-size", 0, "139 upload part size in bytes, or 0 for the adaptive default")
	pollInterval := fs.Duration("poll-interval", time.Second, "interval between remote status polls")
	pollTimeout := fs.Duration("poll-timeout", 30*time.Minute, "maximum time to wait for the remote file")
	noWait := fs.Bool("no-wait", false, "return after upload without polling the remote file")
	verifyRemote := fs.Bool("verify-remote", true, "read and verify the remote AECTR2 header after polling")
	fs.Parse(os.Args[2:])

	if *input == "" || *remotePath == "" || *encryptionPasswordFile == "" {
		fail(fs, fmt.Errorf("--input, --remote-path, and --encryption-password-file are required"))
	}
	if *partSize < 0 {
		fail(fs, fmt.Errorf("--part-size cannot be negative"))
	}
	if *pollInterval <= 0 {
		fail(fs, fmt.Errorf("--poll-interval must be positive"))
	}
	if *pollTimeout < 0 {
		fail(fs, fmt.Errorf("--poll-timeout cannot be negative"))
	}

	authValue, configHost, err := readCredentials(*authorizationFile, *storageConfigFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *personalCloudHost == "" {
		*personalCloudHost = configHost
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	httpClient, err := termuxHTTPClient()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	client, err := direct139.New(direct139.Config{
		Authorization:     authValue,
		PersonalCloudHost: *personalCloudHost,
		HTTPClient:        httpClient,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	parentID, name, err := client.ResolvePath(ctx, *remotePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := persistAuthorization(*authorizationFile, *storageConfigFile, authValue, client.Authorization()); err != nil {
		fmt.Fprintf(os.Stderr, "persist refreshed authorization: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "status=resolved remote_path=%q\n", *remotePath)

	encryptionPassword, err := readSecret(*encryptionPasswordFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	inputFile, err := os.Open(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer inputFile.Close()
	info, err := inputFile.Stat()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !info.Mode().IsRegular() {
		fmt.Fprintf(os.Stderr, "input is not a regular file: %q\n", *input)
		os.Exit(1)
	}

	encryptor, err := encryption.NewLatestContentEncryptor(encryptionPassword, *encryptionType, info.Size())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	temporary, err := os.CreateTemp("", "phone-mover-cipher-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	defer temporary.Close()
	if err := temporary.Chmod(0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	stream, err := encryptor.EncryptReader(bufio.NewReader(inputFile), 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	written, err := io.Copy(temporary, stream)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if written != encryptor.Meta.CiphertextSize {
		fmt.Fprintf(os.Stderr, "encrypted size mismatch: got %d, want %d\n", written, encryptor.Meta.CiphertextSize)
		os.Exit(1)
	}
	if err := temporary.Sync(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	hash, ciphertextSize, err := direct139.HashReader(temporary)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "status=encrypted plain_bytes=%d encrypted_bytes=%d\n", info.Size(), ciphertextSize)

	result, err := client.Upload(ctx, direct139.UploadOptions{
		ParentFileID: parentID,
		Name:         name,
		ContentSize:  ciphertextSize,
		ContentHash:  hash,
		Content:      temporary,
		PartSize:     *partSize,
		Progress:     printUploadProgress,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := persistAuthorization(*authorizationFile, *storageConfigFile, authValue, client.Authorization()); err != nil {
		fmt.Fprintf(os.Stderr, "persist refreshed authorization: %v\n", err)
		os.Exit(1)
	}

	if *noWait {
		fmt.Printf("uploaded path=%q plain_bytes=%d encrypted_bytes=%d already_exist=%t\n", *remotePath, info.Size(), ciphertextSize, result.AlreadyExist)
		return
	}
	remoteFile, err := client.WaitForFile(ctx, parentID, result.FileName, direct139.PollOptions{
		Interval: *pollInterval,
		Timeout:  *pollTimeout,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	verified := false
	verificationType := strings.ToLower(strings.TrimSpace(*encryptionType))
	verificationType = strings.NewReplacer("-", "", "_", "").Replace(verificationType)
	if verificationType == "" {
		verificationType = "aesctr"
	}
	if *verifyRemote && verificationType == "aesctr" {
		if err := client.VerifyRemote(ctx, remoteFile, info.Size()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		verified = true
	} else if *verifyRemote {
		fmt.Fprintln(os.Stderr, "status=remote_verify_skipped reason=header-check-supports-aesctr-only")
	}
	if err := persistAuthorization(*authorizationFile, *storageConfigFile, authValue, client.Authorization()); err != nil {
		fmt.Fprintf(os.Stderr, "persist refreshed authorization: %v\n", err)
		os.Exit(1)
	}
	if verified {
		fmt.Printf("uploaded_and_verified path=%q plain_bytes=%d encrypted_bytes=%d already_exist=%t\n", *remotePath, info.Size(), ciphertextSize, result.AlreadyExist)
		return
	}
	fmt.Printf("uploaded_and_visible path=%q plain_bytes=%d encrypted_bytes=%d already_exist=%t\n", *remotePath, info.Size(), ciphertextSize, result.AlreadyExist)
}
