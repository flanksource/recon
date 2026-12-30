package engines

// AsList accepts both JSON's []any and a Go literal's []string, because a
// profile arrives decoded from jsonb in one case and written in Go in the other.
func AsList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return typed, true
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if item == nil {
				continue
			}
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	}
	return nil, false
}

// StringList is AsList for an option already validated to be a list.
func StringList(value any) []string {
	list, _ := AsList(value)
	return list
}
