package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// Call is one call as ds-config records it.
type Call struct {
	// Tool names what is called.
	Tool string `json:"tool"`

	// Paths is what the call addresses, for the person answering to read.
	Paths []string `json:"paths,omitempty"`

	// InputArgs is the arguments as that person may read them: Shown. It is
	// recorded with the ask and never run.
	InputArgs map[string]any `json:"input_args,omitempty"`

	// ParametersHash identifies the arguments that are run: Hash. An approval
	// given for one set cannot run another.
	ParametersHash string `json:"parameters_hash"`

	// OperationKey is the key the call is made under, for a call that acts once
	// however often it is made under it. An approval's one use is then the
	// key's: the same call may be made again under both, to resend one whose
	// answer was lost. Leave it empty for any other call.
	OperationKey string `json:"-"`
}

// address is what the call addresses: its tool and paths. ds-config decides
// who may answer an ask on these alone.
func (c Call) address() string {
	return fmt.Sprintf("%q %q", c.Tool, c.Paths)
}

// Hash identifies the arguments of a call. input must have been decoded from
// JSON: encoding it back sorts its keys, so equal arguments hash alike.
func Hash(input map[string]any) string {
	if input == nil {
		input = map[string]any{}
	}
	encoded, _ := json.Marshal(input)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// Masked stands in for a value a person must not read.
const Masked = "***"

// What a person is shown of a call's arguments.
const (
	maxShownText  = 500      // characters of one value
	maxShownItems = 50       // entries of one list
	maxShownBytes = 64 << 10 // of all of them, encoded
)

// Shown is the arguments of a call as the person answering reads them: a
// field that schema, the call's JSON Schema, marks format "password" masked,
// and long values cut. A secret the schema cannot mark is the caller's to mask
// first. input is left as it is.
func Shown(schema, input map[string]any) map[string]any {
	properties, _ := schema["properties"].(map[string]any)
	out := make(map[string]any, len(input))
	for k, v := range input {
		if p, _ := properties[k].(map[string]any); p["format"] == "password" {
			out[k] = Masked
			continue
		}
		out[k] = cut(v)
	}
	if encoded, err := json.Marshal(out); err != nil || len(encoded) > maxShownBytes {
		return map[string]any{"omitted": "the arguments are too large to show"}
	}
	return out
}

func cut(v any) any {
	switch v := v.(type) {
	case string:
		return cutText(v)
	case []any:
		kept := make([]any, 0, min(len(v), maxShownItems)+1)
		for _, e := range v[:min(len(v), maxShownItems)] {
			kept = append(kept, cut(e))
		}
		if len(v) > maxShownItems {
			kept = append(kept, fmt.Sprintf("… (%d entries)", len(v)))
		}
		return kept
	case map[string]any:
		kept := make(map[string]any, len(v))
		for k, e := range v {
			kept[k] = cut(e)
		}
		return kept
	}
	return v
}

func cutText(s string) string {
	if n := utf8.RuneCountInString(s); n > maxShownText {
		return string([]rune(s)[:maxShownText]) + fmt.Sprintf("… (%d characters)", n)
	}
	return s
}
