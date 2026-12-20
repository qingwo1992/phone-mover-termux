package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/qingwo1992/phone-mover-termux/direct139"
	encryption "github.com/qingwo1992/phone-mover-termux/internal/encryptcore"
)

// batchDefinition is intentionally JSON-only. Credentials and passwords stay
// in the same protected files used by the single-upload command.
type batchDefinition struct {
	Tasks []batchTaskDefinition `json:"tasks"`
}

type batchTaskDefinition struct {
	Name           string `json:"name,omitempty"`
	Input          string `json:"input"`
	RemotePath     string `json:"remote_path"`
	EncryptionType string `json:"encryption_type,omitempty"`
	PartSize       *int64 `json:"part_size,omitempty"`
	PollInterval   string `json:"poll_interval,omitempty"`
	PollTimeout    string `json:"poll_timeout,omitempty"`
	NoWait         *bool  `json:"no_wait,omitempty"`
	VerifyRemote   *bool  `json:"verify_remote,omitempty"`
}

type batchDefaults struct {
	encryptionType string
	partSize       int64
	pollInterval   time.Duration
	pollTimeout    time.Duration
	noWait         bool
	verifyRemote   bool
}

type batchTask struct {
	name           string
	input          string
	remotePath     string
	encryptionType string
	partSize       int64
	pollInterval   time.Duration
	pollTimeout    time.Duration
	noWait         bool
	verifyRemote   bool
}

type batchTaskOutcome struct {
	plainSize  int64
	cipherSize int64
	upload     direct139.UploadResult
	status     string
	verified   bool
}

type batchRuntime struct {
	client                 *direct139.Client
	password               string
	authorizationFile      string
	storageConfigFile      string
	persistedAuthorization string
}

func loadBatchDefinition(path string) (batchDefinition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return batchDefinition{}, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return batchDefinition{}, fmt.Errorf("batch task file %q is empty", path)
	}

	trimmed := bytes.TrimSpace(data)
	if trimmed[0] == '[' {
		var tasks []batchTaskDefinition
		if err := decodeBatchJSON(trimmed, &tasks); err != nil {
			return batchDefinition{}, fmt.Errorf("read batch task file %q: %w", path, err)
		}
		return batchDefinition{Tasks: tasks}, nil
	}

	var definition batchDefinition
	if err := decodeBatchJSON(trimmed, &definition); err != nil {
		return batchDefinition{}, fmt.Errorf("read batch task file %q: %w", path, err)
	}
	return definition, nil
}

func decodeBatchJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func resolveBatchTask(definition batchTaskDefinition, baseDir string, defaults batchDefaults) (batchTask, error) {
	input := strings.TrimSpace(definition.Input)
	if input == "" {
		return batchTask{}, fmt.Errorf("input is required")
	}
	if !filepath.IsAbs(input) {
		resolvedBase, err := filepath.Abs(baseDir)
		if err != nil {
			return batchTask{}, fmt.Errorf("resolve task file directory: %w", err)
		}
		input = filepath.Join(resolvedBase, input)
		resolvedInput, err := filepath.Abs(input)
		if err != nil {
			return batchTask{}, fmt.Errorf("resolve input: %w", err)
		}
		relative, err := filepath.Rel(resolvedBase, resolvedInput)
		if err != nil {
			return batchTask{}, fmt.Errorf("check input path: %w", err)
		}
		if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return batchTask{}, fmt.Errorf("relative input path escapes task file directory")
		}
		input = resolvedInput
	}
	remotePath := strings.TrimSpace(definition.RemotePath)
	if remotePath == "" {
		return batchTask{}, fmt.Errorf("remote_path is required")
	}

	encryptionType := strings.TrimSpace(definition.EncryptionType)
	if encryptionType == "" {
		encryptionType = defaults.encryptionType
	}
	if encryptionType == "" {
		encryptionType = "aesctr"
	}

	partSize := defaults.partSize
	if definition.PartSize != nil {
		if *definition.PartSize < 0 {
			return batchTask{}, fmt.Errorf("part_size cannot be negative")
		}
		partSize = *definition.PartSize
	}

	pollInterval := defaults.pollInterval
	if strings.TrimSpace(definition.PollInterval) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(definition.PollInterval))
		if err != nil || parsed <= 0 {
			if err == nil {
				err = fmt.Errorf("must be positive")
			}
			return batchTask{}, fmt.Errorf("poll_interval %q is invalid: %w", definition.PollInterval, err)
		}
		pollInterval = parsed
	}

	pollTimeout := defaults.pollTimeout
	if strings.TrimSpace(definition.PollTimeout) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(definition.PollTimeout))
		if err != nil || parsed < 0 {
			if err == nil {
				err = fmt.Errorf("must not be negative")
			}
			return batchTask{}, fmt.Errorf("poll_timeout %q is invalid: %w", definition.PollTimeout, err)
		}
		pollTimeout = parsed
	}

	noWait := defaults.noWait
	if definition.NoWait != nil {
		noWait = *definition.NoWait
	}
	verifyRemote := defaults.verifyRemote
	if definition.VerifyRemote != nil {
		verifyRemote = *definition.VerifyRemote
	}

	name := strings.TrimSpace(definition.Name)
	if name == "" {
		name = remotePath
	}
	return batchTask{
		name:           name,
		input:          input,
		remotePath:     remotePath,
		encryptionType: encryptionType,
		partSize:       partSize,
		pollInterval:   pollInterval,
		pollTimeout:    pollTimeout,
		noWait:         noWait,
		verifyRemote:   verifyRemote,
	}, nil
}

func (runtime *batchRuntime) persistAuthorization() error {
	if runtime == nil || runtime.client == nil {
		return nil
	}
	current := runtime.client.Authorization()
	if current == "" || current == runtime.persistedAuthorization {
		return nil
	}
	if err := persistAuthorization(runtime.authorizationFile, runtime.storageConfigFile, runtime.persistedAuthorization, current); err != nil {
		return err
	}
	runtime.persistedAuthorization = current
	return nil
}

func (runtime *batchRuntime) runTask(ctx context.Context, task batchTask) (outcome batchTaskOutcome, err error) {
	fileInfo, err := os.Lstat(task.input)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("stat input: %w", err)
	}
	if fileInfo.Mode()&os.ModeSymlink != 0 {
		return batchTaskOutcome{}, fmt.Errorf("input must not be a symbolic link")
	}
	inputFile, err := os.Open(task.input)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("open input: %w", err)
	}
	defer inputFile.Close()
	info, err := inputFile.Stat()
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("stat input: %w", err)
	}
	if !info.Mode().IsRegular() {
		return batchTaskOutcome{}, fmt.Errorf("input is not a regular file")
	}

	encryptor, err := encryption.NewLatestContentEncryptor(runtime.password, task.encryptionType, info.Size())
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("create encryptor: %w", err)
	}
	temporary, err := os.CreateTemp("", "phone-mover-batch-cipher-*")
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("create encrypted temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return batchTaskOutcome{}, fmt.Errorf("protect encrypted temporary file: %w", err)
	}
	stream, err := encryptor.EncryptReader(bufio.NewReader(inputFile), 0)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("start encryption: %w", err)
	}
	written, err := io.Copy(temporary, stream)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("encrypt input: %w", err)
	}
	if written != encryptor.Meta.CiphertextSize {
		return batchTaskOutcome{}, fmt.Errorf("encrypted size mismatch: got %d, want %d", written, encryptor.Meta.CiphertextSize)
	}
	if err := temporary.Sync(); err != nil {
		return batchTaskOutcome{}, fmt.Errorf("sync encrypted temporary file: %w", err)
	}
	hash, ciphertextSize, err := direct139.HashReader(temporary)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("hash encrypted input: %w", err)
	}
	fmt.Fprintf(os.Stderr, "task=%q status=encrypted plain_bytes=%d encrypted_bytes=%d\n", task.name, info.Size(), ciphertextSize)

	parentID, name, err := runtime.client.ResolvePath(ctx, task.remotePath)
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("resolve remote path: %w", err)
	}
	fmt.Fprintf(os.Stderr, "task=%q status=resolved remote_path=%q\n", task.name, task.remotePath)
	result, err := runtime.client.Upload(ctx, direct139.UploadOptions{
		ParentFileID: parentID,
		Name:         name,
		ContentSize:  ciphertextSize,
		ContentHash:  hash,
		Content:      temporary,
		PartSize:     task.partSize,
		Progress: func(progress direct139.UploadProgress) {
			printBatchUploadProgress(task.name, progress)
		},
	})
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("upload: %w", err)
	}

	outcome = batchTaskOutcome{
		plainSize:  info.Size(),
		cipherSize: ciphertextSize,
		upload:     result,
		status:     "uploaded",
	}
	if task.noWait {
		return outcome, nil
	}
	remoteFile, err := runtime.client.WaitForFile(ctx, parentID, result.FileName, direct139.PollOptions{
		Interval: task.pollInterval,
		Timeout:  task.pollTimeout,
	})
	if err != nil {
		return batchTaskOutcome{}, fmt.Errorf("wait for remote file: %w", err)
	}
	verificationType := strings.ToLower(strings.TrimSpace(task.encryptionType))
	verificationType = strings.NewReplacer("-", "", "_", "").Replace(verificationType)
	if verificationType == "" {
		verificationType = "aesctr"
	}
	if task.verifyRemote && verificationType == "aesctr" {
		if err := runtime.client.VerifyRemote(ctx, remoteFile, info.Size()); err != nil {
			return batchTaskOutcome{}, fmt.Errorf("verify remote: %w", err)
		}
		outcome.verified = true
		outcome.status = "uploaded_and_verified"
	} else if task.verifyRemote {
		fmt.Fprintf(os.Stderr, "task=%q status=remote_verify_skipped reason=header-check-supports-aesctr-only\n", task.name)
		outcome.status = "uploaded_and_visible"
	} else {
		outcome.status = "uploaded_and_visible"
	}
	return outcome, nil
}

func printBatchUploadProgress(name string, progress direct139.UploadProgress) {
	if progress.TotalBytes > 0 && progress.PartNumber > 0 && progress.Parts > 0 {
		fmt.Fprintf(os.Stderr, "task=%q status=upload phase=%s part=%d/%d bytes=%d/%d\n", name, progress.Phase, progress.PartNumber, progress.Parts, progress.BytesUploaded, progress.TotalBytes)
		return
	}
	if progress.TotalBytes > 0 && progress.PartNumber > 0 {
		fmt.Fprintf(os.Stderr, "task=%q status=upload phase=%s part=%d bytes=%d/%d\n", name, progress.Phase, progress.PartNumber, progress.BytesUploaded, progress.TotalBytes)
		return
	}
	fmt.Fprintf(os.Stderr, "task=%q status=upload phase=%s\n", name, progress.Phase)
}

func runBatchCommand(args []string) int {
	fs := flag.NewFlagSet("batch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var tasksPath string
	fs.StringVar(&tasksPath, "tasks", "", "JSON batch task definition file")
	fs.StringVar(&tasksPath, "tasks-file", "", "alias for --tasks")
	authorizationFile := fs.String("authorization-file", "", "file containing the 139 Basic authorization value")
	storageConfigFile := fs.String("storage-config", "", "JSON file containing authorization and optional personal_cloud_host")
	personalCloudHost := fs.String("personal-cloud-host", "", "optional 139 personal cloud API host")
	encryptionPasswordFile := fs.String("encryption-password-file", "", "file containing the content encryption password")
	encryptionType := fs.String("encryption-type", "aesctr", "default encryption type for tasks")
	partSize := fs.Int64("part-size", 0, "default 139 upload part size in bytes, or 0 for adaptive default")
	pollInterval := fs.Duration("poll-interval", time.Second, "default interval between remote status polls")
	pollTimeout := fs.Duration("poll-timeout", 30*time.Minute, "default maximum time to wait for remote files")
	noWait := fs.Bool("no-wait", false, "default to return after upload without polling")
	verifyRemote := fs.Bool("verify-remote", true, "default to verify remote AECTR2 headers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if tasksPath == "" || *encryptionPasswordFile == "" {
		fmt.Fprintln(os.Stderr, "--tasks and --encryption-password-file are required")
		fs.Usage()
		return 2
	}
	if *partSize < 0 {
		fmt.Fprintln(os.Stderr, "--part-size cannot be negative")
		return 2
	}
	if *pollInterval <= 0 {
		fmt.Fprintln(os.Stderr, "--poll-interval must be positive")
		return 2
	}
	if *pollTimeout < 0 {
		fmt.Fprintln(os.Stderr, "--poll-timeout cannot be negative")
		return 2
	}

	definitionPath, err := filepath.Abs(tasksPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve batch task file: %v\n", err)
		return 2
	}
	definition, err := loadBatchDefinition(definitionPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if len(definition.Tasks) == 0 {
		fmt.Fprintf(os.Stderr, "batch task file %q has no tasks\n", definitionPath)
		return 2
	}

	authorization, configHost, err := readCredentials(*authorizationFile, *storageConfigFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *personalCloudHost == "" {
		*personalCloudHost = configHost
	}
	password, err := readSecret(*encryptionPasswordFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	httpClient, err := termuxHTTPClient()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client, err := direct139.New(direct139.Config{
		Authorization:     authorization,
		PersonalCloudHost: *personalCloudHost,
		HTTPClient:        httpClient,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	runtime := &batchRuntime{
		client:                 client,
		password:               password,
		authorizationFile:      *authorizationFile,
		storageConfigFile:      *storageConfigFile,
		persistedAuthorization: authorization,
	}
	defaults := batchDefaults{
		encryptionType: *encryptionType,
		partSize:       *partSize,
		pollInterval:   *pollInterval,
		pollTimeout:    *pollTimeout,
		noWait:         *noWait,
		verifyRemote:   *verifyRemote,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	baseDir := filepath.Dir(definitionPath)
	succeeded := 0
	failed := 0
	for index, definitionTask := range definition.Tasks {
		name := strings.TrimSpace(definitionTask.Name)
		if name == "" {
			name = strings.TrimSpace(definitionTask.RemotePath)
		}
		if name == "" {
			name = fmt.Sprintf("task-%d", index+1)
		}
		var task batchTask
		var outcome batchTaskOutcome
		task, taskErr := resolveBatchTask(definitionTask, baseDir, defaults)
		if taskErr == nil {
			name = task.name
			outcome, taskErr = runtime.runTask(ctx, task)
		}
		if persistErr := runtime.persistAuthorization(); persistErr != nil {
			if taskErr == nil {
				taskErr = fmt.Errorf("persist refreshed authorization: %w", persistErr)
			} else {
				taskErr = fmt.Errorf("%w; persist refreshed authorization: %v", taskErr, persistErr)
			}
		}
		if taskErr != nil {
			failed++
			fmt.Fprintf(os.Stderr, "batch_task index=%d name=%q status=failed error=%q\n", index+1, name, taskErr.Error())
			continue
		}
		fmt.Printf("batch_task index=%d name=%q status=%s path=%q plain_bytes=%d encrypted_bytes=%d already_exist=%t\n", index+1, task.name, outcome.status, task.remotePath, outcome.plainSize, outcome.cipherSize, outcome.upload.AlreadyExist)
		succeeded++
	}
	fmt.Printf("batch_summary total=%d succeeded=%d failed=%d\n", len(definition.Tasks), succeeded, failed)
	if failed > 0 {
		return 1
	}
	return 0
}
