// Host entry points for scan protocol validation.
package vmbridge

// ReadProductRequest reads and validates a product scan request.
func ReadProductRequest(path, expected string) (map[string]any, error) {
	return request(path, expected)
}

// ValidateProductProgress checks a product progress message.
func ValidateProductProgress(value map[string]any) error {
	_, err := progress(value)
	return err
}

// ValidateProductReport matches a product report to its request.
func ValidateProductReport(value, requested map[string]any) error {
	return report(value, requested)
}

// DecodeObject decodes an object from a single JSON message.
func DecodeObject(body []byte) (map[string]any, error) {
	value, err := decode(body)
	result, ok := value.(object)
	if err != nil || !ok {
		return nil, errInvalid
	}
	return result, nil
}

// ValidateFixturePreflight checks fixture readiness without a product definition.
func ValidateFixturePreflight(value map[string]any) bool {
	return preflight(value, object{})
}

// NormalizeWorkspace returns a normalized workspace observation.
func NormalizeWorkspace(value map[string]any) (map[string]any, error) {
	return workspace(value)
}
