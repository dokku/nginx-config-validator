package rules

// catalog is every built-in rule, in the order they run
var catalog = []Rule{}

// Catalog returns every built-in rule
func Catalog() []Rule {
	return append([]Rule{}, catalog...)
}

// register adds rules to the catalog; rule files call it from init
func register(rules ...Rule) {
	catalog = append(catalog, rules...)
}

// Find returns a built-in rule by ID
func Find(id string) (Rule, bool) {
	for _, rule := range catalog {
		if rule.Meta().ID == id {
			return rule, true
		}
	}
	return nil, false
}
