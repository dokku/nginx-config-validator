package validator

// countTokens returns an upper bound on how many tokens the parser reads from a config file, without allocating. A
// token starts at the start of the file, after whitespace, a ;, { or }, or after a quote, as the ) in if ("a") does, so
// every byte that is none of those and follows one of them is counted, and so is a quote that follows one of them.
// Words in comments, in quoted strings and in Lua block bodies are counted too, so the bound can be well above the real
// count, but never below it
func countTokens(data []byte) int {
	count := 0
	boundary := true
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n', ';', '{', '}':
			boundary = true
		case '"', '\'':
			if boundary {
				count++
			}
			boundary = true
		default:
			if boundary {
				count++
			}
			boundary = false
		}
	}
	return count
}
