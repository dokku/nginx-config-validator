package validator

import (
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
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

// TestCountTokensIsAnUpperBound checks that countTokens is never below the number of tokens the parser reads, in the
// read buffer mode the loader uses and with the default lexer, on the stock configs, on random configs built from the
// bytes that start, end and quote tokens, read through small buffers too so that refills land inside them, and on
// configs with parameters, comments and Lua strings of up to a full buffer, around where nginx refills its buffer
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
	long := [][]byte{}
	for range 3000 {
		length := 1500 + random.Intn(2700)
		run := strings.Repeat("a", length)
		words := strings.Repeat("a b ", length/4)
		prefix := strings.Repeat("x;\n", random.Intn(1400))
		switch random.Intn(6) {
		case 0:
			long = append(long, []byte(prefix+"a "+run+" b;\nc d;\n"))
		case 1:
			long = append(long, []byte(prefix+"a \""+words+"\" '"+run+"' b;\n"))
		case 2:
			long = append(long, []byte(prefix+"# "+words+"\na b;\n"))
		case 3:
			long = append(long, []byte(prefix+"content_by_lua_block {\n  local s = \""+words+"\"\n}\na b;\n"))
		case 4:
			long = append(long, []byte(prefix+"content_by_lua_block {\n  local s = [["+words+"]] -- "+words+"\n}\na b;\n"))
		default:
			long = append(long, []byte(prefix+"content_by_lua_block {\n  local s = 'a\\\n"+words+"' }\na b c;\n"))
		}
	}
	parsedAny := false
	parsedLong := 0
	check := func(data []byte, options nginxconfig.ParseOptions) bool {
		statements, err := nginxconfig.ParseWithOptions(data, "test.conf", options)
		if err != nil {
			return false
		}
		if parsed, counted := parsedTokens(statements), countTokens(data); parsed > counted {
			t.Fatalf("%q with read buffer %d: the parser read %d tokens, countTokens said at most %d", data, options.ReadBufferSize, parsed, counted)
		}
		return len(statements) > 0
	}
	for _, data := range inputs {
		for _, size := range []int{0, nginxconfig.NginxReadBufferSize, 8, 16} {
			parsedAny = check(data, nginxconfig.ParseOptions{ReadBufferSize: size}) || parsedAny
		}
	}
	for _, data := range long {
		check(data, nginxconfig.ParseOptions{})
		if check(data, nginxconfig.ParseOptions{ReadBufferSize: nginxconfig.NginxReadBufferSize}) {
			parsedLong++
		}
	}
	if !parsedAny || parsedLong < len(long)/4 {
		t.Fatalf("too few inputs parsed: any %v, %d of %d long ones in the read buffer mode", parsedAny, parsedLong, len(long))
	}
	t.Logf("%d of %d long inputs parsed in the read buffer mode", parsedLong, len(long))
}
