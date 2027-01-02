package validator

import (
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	nginxconfig "github.com/dokku/nginx-config-parser"
)

// parsedTokens counts the tokens of every statement the parser reads, in blocks too
func parsedTokens(statements []*nginxconfig.Statement) int {
	count := 0
	for _, statement := range statements {
		count += len(statement.Tokens) + parsedTokens(statement.Block)
	}
	return count
}

// TestCountTokensIsAnUpperBound checks that countTokens is never below the number of tokens the parser reads, on the
// stock configs and on random configs built from the bytes that start, end and quote tokens
func TestCountTokensIsAnUpperBound(t *testing.T) {
	inputs := [][]byte{
		[]byte("content_by_lua_block { ngx.say(\"a b\") }"),
		[]byte("location / { access_by_lua_block {local a = '}' .. [[ { ]]} return 200; }"),
		[]byte("if ($a~\"b\"){return 200;}"),
		[]byte("a\"b\"c 'd'\"e\";"),
		[]byte("a\r\nb\rc;\r\nd\r{\re\r}\r\n"),
	}
	for _, root := range []string{filepath.Join("..", "presets", "testdata"), "testdata"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			inputs = append(inputs, data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	const alphabet = "ab \t\r\n;{}\"'\\#()$"
	random := rand.New(rand.NewSource(1))
	for range 200000 {
		data := make([]byte, random.Intn(24))
		for i := range data {
			data[i] = alphabet[random.Intn(len(alphabet))]
		}
		inputs = append(inputs, data)
	}
	parsedAny := false
	for _, data := range inputs {
		statements, err := nginxconfig.Parse(data, "test.conf")
		if err != nil {
			continue
		}
		parsedAny = parsedAny || len(statements) > 0
		if parsed, counted := parsedTokens(statements), countTokens(data); parsed > counted {
			t.Fatalf("%q: the parser read %d tokens, countTokens said at most %d", data, parsed, counted)
		}
	}
	if !parsedAny {
		t.Fatal("no input parsed")
	}
}
