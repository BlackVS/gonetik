package storageformat

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

// MergeSettingsJSON updates owned fields while preserving unknown fields,
// including nested objects and exact JSON numbers. Callers still use their
// normal revision fence when storing the sealed result.
func MergeSettingsJSON(previous []byte, settings any) ([]byte, error) {
	next, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	if len(previous) == 0 {
		return next, nil
	}
	return mergeSettingsObjects(previous, next)
}

func mergeSettingsObjects(previous, next []byte) ([]byte, error) {
	var old, owned map[string]json.RawMessage
	if json.Unmarshal(previous, &old) != nil || old == nil {
		return nil, errors.New("stored settings are not a JSON object")
	}
	if json.Unmarshal(next, &owned) != nil || owned == nil {
		return nil, errors.New("updated settings are not a JSON object")
	}
	for key, value := range owned {
		var nestedOld, nestedNew map[string]json.RawMessage
		// JSON field matching in Go is case-insensitive. Remove legacy aliases so
		// the preserved field cannot override an edited owned value on the next read.
		for existing := range old {
			if existing != key && strings.EqualFold(existing, key) {
				if _, found := old[key]; !found {
					old[key] = old[existing]
				}
				delete(old, existing)
			}
		}
		if json.Unmarshal(old[key], &nestedOld) == nil && nestedOld != nil && json.Unmarshal(value, &nestedNew) == nil && nestedNew != nil {
			merged, err := mergeSettingsObjects(old[key], value)
			if err != nil {
				return nil, err
			}
			value = merged
		}
		old[key] = value
	}
	return json.Marshal(old)
}

// UnknownSettingsFields counts unowned JSON fields without returning their
// names or values. Even a field name can contain sensitive operator input.
func UnknownSettingsFields(raw []byte, shape any) (int, error) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return 0, errors.New("stored settings are not a JSON object")
	}
	return countUnknownSettings(object, reflect.TypeOf(shape)), nil
}

func countUnknownSettings(object map[string]json.RawMessage, shape reflect.Type) int {
	if shape.Kind() == reflect.Pointer {
		shape = shape.Elem()
	}
	if shape.Kind() != reflect.Struct {
		return 0
	}
	fields := map[string]reflect.Type{}
	for i := 0; i < shape.NumField(); i++ {
		field := shape.Field(i)
		if !field.IsExported() {
			continue
		}
		name := strings.Split(field.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		fields[strings.ToLower(name)] = field.Type
	}
	count := 0
	for name, value := range object {
		field, ok := fields[strings.ToLower(name)]
		if !ok {
			count++
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(value, &nested) == nil && nested != nil {
			count += countUnknownSettings(nested, field)
		}
	}
	return count
}
