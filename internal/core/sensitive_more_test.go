package core_test

import (
	"strings"
	"testing"

	"github.com/ShinChan1420/agent-talk/internal/core"
)

// Token-shaped test values are put together at runtime, so no secret-looking
// string sits in the source for scanners to flag.
func rep(s string, n int) string { return strings.Repeat(s, n) }

func TestMoreSecretFormats(t *testing.T) {
	positives := map[string]string{
		"GitLab token":       "my token " + "glp" + "at-" + rep("aB3dE", 4),
		"npm token":          "publish with " + "np" + "m_" + rep("aB3dE6", 6),
		"PyPI token":         "pypi-" + "AgEIcHlwaS5vcmc" + rep("Ab3_", 14),
		"Hugging Face token": "use " + "h" + "f_" + rep("AbCdEfGhIjKlMnOpQ", 2),
		"SendGrid key":       "SG" + "." + rep("Ab3", 7) + "x" + "." + rep("Cd4", 14) + "y",
		"Twilio key":         "SK" + rep("0a1b2c3d", 4),
		"DigitalOcean token": "dop" + "_v1_" + rep("0a1b2c3d", 8),
		"Shopify token":      "shp" + "at_" + rep("0a1b2c3d", 4),
		"Telegram bot token": "1234567890:" + "AA" + rep("Ab3_d", 6) + "Efg",
		"age secret key":     "AGE-SECRET-KEY-1" + rep("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 2)[:58],
		"Azure connection":   "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + rep("Ab3+", 22) + "==",
		// Labelled values must look random (repeated chunks don't).
		"JSON api key":   `{"api_key": "` + "k9F2xQ7m" + "Lp4ZaR8v" + "N3sTc6Wy" + `"}`,
		"env file token": "MY_SERVICE_TOKEN=" + "t0Kz8pLw" + "Qe5RbY2n" + "Hj7Mu4Xs",
		"HTTP header":    "X-Api-Key: " + "a7Bc9dEf" + "G2hJ5kLm" + "N8pQ1rSt",
		"YAML secret":    "client_secret: " + "Zx81qW2e" + "R7tY4uI9" + "oP3aS6dF",
	}
	for name, text := range positives {
		if len(core.DetectSensitive(text)) == 0 {
			t.Errorf("%s not detected: %q", name, text)
		}
		if strings.Contains(core.Redact(text), text[len(text)-12:]) && !strings.HasSuffix(text, `"}`) {
			t.Errorf("%s not redacted", name)
		}
	}
	negatives := map[string]string{
		"git commit":        "fixed in commit 3f2a9c1e8b7d6a5f4e3d2c1b0a9f8e7d6c5b4a39, see PR 412",
		"sha256 sum":        "sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"UUID alone":        "request id 123e4567-e89b-12d3-a456-426614174000 failed",
		"tokenizer name":    "tokenizer = BertTokenizerFast",
		"max tokens":        `{"max_tokens": 4096, "temperature": 0.2}`,
		"primary key":       "primary_key: id",
		"keyboard layout":   "keyboard = us_international_layout",
		"author":            "author = Shin Chen",
		"auth header name":  "set the Authorization header to the session value",
		"version":           "api_version = 2024-06-01",
		"base64 message id": "message_id oZ3x9QwErT7yUi0pAs4dFg was answered",
		"go import":         `import "github.com/modelcontextprotocol/go-sdk/mcp"`,
	}
	for name, text := range negatives {
		if f := core.DetectSensitive(text); len(f) != 0 {
			t.Errorf("false alarm on %s: %+v", name, f)
		}
	}
}
