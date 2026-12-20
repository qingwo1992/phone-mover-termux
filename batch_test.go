package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadBatchDefinitionAndResolveRelativeInput(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	path := filepath.Join(directory, "tasks.json")
	content := `{"tasks":[{"input":"clip.bin","remote_path":"encrypt/clip.bin","part_size":0,"no_wait":true}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	definition, err := loadBatchDefinition(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(definition.Tasks) != 1 {
		t.Fatalf("got %d tasks, want 1", len(definition.Tasks))
	}
	task, err := resolveBatchTask(definition.Tasks[0], directory, batchDefaults{
		encryptionType: "aesctr",
		pollInterval:   time.Second,
		pollTimeout:    time.Minute,
		verifyRemote:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.input != filepath.Join(directory, "clip.bin") {
		t.Fatalf("input = %q, want task-file-relative path", task.input)
	}
	if task.partSize != 0 || !task.noWait || !task.verifyRemote {
		t.Fatalf("unexpected resolved options: %+v", task)
	}
}

func TestLoadBatchDefinitionRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(path, []byte(`{"tasks":[{"input":"a","remote_path":"b","password":"secret"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadBatchDefinition(path)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("error = %v, want unknown-field rejection", err)
	}
}

func TestResolveBatchTaskRejectsInvalidPollDuration(t *testing.T) {
	t.Parallel()
	_, err := resolveBatchTask(batchTaskDefinition{
		Input:        "a",
		RemotePath:   "b",
		PollInterval: "0s",
	}, ".", batchDefaults{pollInterval: time.Second})
	if err == nil || !strings.Contains(err.Error(), "poll_interval") {
		t.Fatalf("error = %v, want poll_interval validation", err)
	}
}

func TestResolveBatchTaskRejectsRelativePathEscape(t *testing.T) {
	t.Parallel()
	_, err := resolveBatchTask(batchTaskDefinition{
		Input:      "../outside.bin",
		RemotePath: "encrypt/outside.bin",
	}, "/tmp/tasks", batchDefaults{})
	if err == nil || !strings.Contains(err.Error(), "escapes") {
		t.Fatalf("error = %v, want relative path escape rejection", err)
	}
}
