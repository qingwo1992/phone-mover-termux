package direct139

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestSignIsDeterministic(t *testing.T) {
	got := Sign(`{"name":"测试","size":3}`, "2026-12-20 21:00:00", "0123456789abcdef")
	want := "94D7005D9939E976BD1F59D51BE2E8CD"
	if got != want {
		t.Fatalf("Sign() = %q, want %q", got, want)
	}
}

func TestParseAuthorization(t *testing.T) {
	expires := time.Now().Add(2 * time.Hour).UnixMilli()
	raw := "pc:account:token|x|y|" + strconv.FormatInt(expires, 10)
	auth := base64.StdEncoding.EncodeToString([]byte(raw))
	prefix, account, token, gotExpiry, err := parseAuthorization(auth)
	if err != nil {
		t.Fatal(err)
	}
	if prefix != "pc" || account != "account" || token != "token|x|y|"+strconv.FormatInt(expires, 10) {
		t.Fatalf("unexpected parsed authorization fields")
	}
	if gotExpiry.UnixMilli() != expires {
		t.Fatalf("expiry = %d, want %d", gotExpiry.UnixMilli(), expires)
	}
}

func TestMakePartInfos(t *testing.T) {
	parts := makePartInfos(250, 100)
	if len(parts) != 3 {
		t.Fatalf("got %d parts, want 3", len(parts))
	}
	wantSizes := []int64{100, 100, 50}
	for i, part := range parts {
		if part.PartNumber != int64(i+1) || part.PartSize != wantSizes[i] || part.ParallelHashCtx.PartOffset != int64(i*100) {
			t.Fatalf("part %d = %+v", i, part)
		}
	}
}

func TestCleanRemotePath(t *testing.T) {
	got, err := cleanRemotePath(`/encrypt/video.mp4`)
	if err != nil || got != "encrypt/video.mp4" {
		t.Fatalf("cleanRemotePath() = %q, %v", got, err)
	}
	for _, input := range []string{"", "../escape.bin", "encrypt/../escape.bin"} {
		if _, err := cleanRemotePath(input); err == nil {
			t.Fatalf("cleanRemotePath(%q) unexpectedly succeeded", input)
		}
	}
}

func TestUploadPartRequiresHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := server.Client()
	for _, uploadURL := range []string{
		"http://example.test/upload",
		"ftp://example.test/upload",
		"/relative/upload",
	} {
		err := uploadPart(t.Context(), client, bytes.NewReader([]byte("data")), 4, uploadURL)
		if err == nil {
			t.Fatalf("uploadPart(%q) unexpectedly succeeded", uploadURL)
		}
	}
	if err := uploadPart(t.Context(), client, io.LimitReader(bytes.NewReader([]byte("data")), 4), 4, server.URL+"/upload"); err != nil {
		t.Fatalf("uploadPart(HTTPS) failed: %v", err)
	}
}
