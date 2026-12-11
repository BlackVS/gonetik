package config

import (
	"encoding/json"

	"github.com/go-viper/mapstructure/v2"
)

// CaptureJSON encodes effective known settings in the ordinary configuration
// format. The result contains secrets and belongs only in private capture data.
func CaptureJSON(cfg Config) ([]byte, error) {
	var settings map[string]any
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{TagName: "koanf", Result: &settings})
	if err != nil {
		return nil, err
	}
	if err = decoder.Decode(cfg); err != nil {
		return nil, err
	}
	return json.Marshal(settings)
}
