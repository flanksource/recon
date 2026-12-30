package engines

import "fmt"

// Constraints a provider-backed engine puts on the schemas SchemaFromSections
// builds, which the form vocabulary cannot express on its own.

// AddProvider writes the provider field the catalog selects a variant by.
//
// Built here rather than declared as a Field because it is not an option: it is
// pinned to one value, read-only, and required.
func AddProvider(schema JSONSchema, id, description string) error {
	properties, ok := schema["properties"].(JSONSchema)
	if !ok {
		return fmt.Errorf("provider %s: schema has no properties", id)
	}
	properties["provider"] = JSONSchema{
		"type": "string", "title": "Provider", "description": description,
		"const": id, "readOnly": true, "x-section": "provider",
	}

	order, ok := schema["x-order"].([]string)
	if !ok {
		return fmt.Errorf("provider %s: schema has no field order", id)
	}
	schema["x-order"] = append([]string{"provider"}, order...)

	layout, ok := schema["x-sections"].([]OptionSection)
	if !ok {
		return fmt.Errorf("provider %s: schema has no sections", id)
	}
	schema["x-sections"] = append([]OptionSection{{
		ID: "provider", Title: "Provider", Description: description,
	}}, layout...)

	return require(schema, "provider")
}

// DenullifyItems removes the null option from every list's element type.
//
// The form vocabulary makes each option nullable so a field can be cleared, and
// for a scalar that is right. For an element of a list it is not: there is no
// unset element, and leaving it in puts "<nil>" in the values a rejection
// message says are allowed.
func DenullifyItems(schema JSONSchema) error {
	properties, ok := schema["properties"].(JSONSchema)
	if !ok {
		return fmt.Errorf("schema has no properties")
	}
	for key, value := range properties {
		property, ok := value.(JSONSchema)
		if !ok {
			return fmt.Errorf("option %q is not a schema", key)
		}
		items, ok := property["items"].(JSONSchema)
		if !ok {
			continue
		}
		if types, ok := items["type"].([]string); ok && len(types) > 0 {
			items["type"] = types[0]
		}
		if values, ok := items["enum"].([]any); ok && len(values) > 0 && values[len(values)-1] == nil {
			items["enum"] = values[:len(values)-1]
		}
	}
	return nil
}

// RequireText makes a field mandatory and refuses the empty and null values the
// form vocabulary otherwise permits. A required key set to null passes `required`
// and then names nothing, which is exactly the target that would be scanned as ""
// — so the constraint has to say non-empty string, not merely present.
func RequireText(schema JSONSchema, key string) error {
	property, err := schemaProperty(schema, key)
	if err != nil {
		return err
	}
	property["type"] = "string"
	property["minLength"] = 1
	return require(schema, key)
}

// RequireList makes a list field mandatory and non-empty, for the same reason
// RequireText refuses "": a required list set to null or [] is a scan that
// declares it looked for nothing.
func RequireList(schema JSONSchema, key string) error {
	property, err := schemaProperty(schema, key)
	if err != nil {
		return err
	}
	property["type"] = "array"
	property["minItems"] = 1
	return require(schema, key)
}

// RequireAbsolutePath constrains a path field to one that resolves the same
// wherever it is read from.
func RequireAbsolutePath(schema JSONSchema, key string) error {
	property, err := schemaProperty(schema, key)
	if err != nil {
		return err
	}
	property["pattern"] = `^/`
	return nil
}

func require(schema JSONSchema, key string) error {
	if _, err := schemaProperty(schema, key); err != nil {
		return err
	}
	existing, _ := schema["required"].([]string)
	schema["required"] = append(existing, key)
	return nil
}

func schemaProperty(schema JSONSchema, key string) (JSONSchema, error) {
	properties, ok := schema["properties"].(JSONSchema)
	if !ok {
		return nil, fmt.Errorf("schema has no properties")
	}
	property, ok := properties[key].(JSONSchema)
	if !ok {
		return nil, fmt.Errorf("schema has no option %q", key)
	}
	return property, nil
}
