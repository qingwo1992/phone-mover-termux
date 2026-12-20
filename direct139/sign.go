package direct139

import (
	"crypto/md5" // #nosec G501 -- MD5 is required by the 139 web API signature.
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/url"
	"sort"
	"strings"
)

const signAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// Sign computes the mcloud-sign value used by the 139 personal API. The
// algorithm mirrors the driver exactly, including URI escaping, character
// sorting, base64, and the two-stage MD5 construction.
func Sign(body, timestamp, randomValue string) string {
	escaped := encodeURIComponent(body)
	characters := make([]string, 0, len(escaped))
	for _, r := range escaped {
		characters = append(characters, string(r))
	}
	sort.Strings(characters)
	canonical := base64.StdEncoding.EncodeToString([]byte(strings.Join(characters, "")))
	left := md5Hex(canonical)
	right := md5Hex(timestamp + ":" + randomValue)
	return strings.ToUpper(md5Hex(left + right))
}

func encodeURIComponent(value string) string {
	value = url.QueryEscape(value)
	value = strings.ReplaceAll(value, "+", "%20")
	value = strings.ReplaceAll(value, "%21", "!")
	value = strings.ReplaceAll(value, "%27", "'")
	value = strings.ReplaceAll(value, "%28", "(")
	value = strings.ReplaceAll(value, "%29", ")")
	value = strings.ReplaceAll(value, "%2A", "*")
	return value
}

func md5Hex(value string) string {
	sum := md5.Sum([]byte(value)) // #nosec G401 -- required wire protocol hash.
	return hex.EncodeToString(sum[:])
}

func cryptoRandomString(length int) (string, error) {
	if length < 0 {
		return "", fmt.Errorf("random string length cannot be negative")
	}
	result := make([]byte, length)
	alphabetLength := big.NewInt(int64(len(signAlphabet)))
	for i := range result {
		index, err := rand.Int(rand.Reader, alphabetLength)
		if err != nil {
			return "", err
		}
		result[i] = signAlphabet[index.Int64()]
	}
	return string(result), nil
}

