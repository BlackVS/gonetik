package webui

import (
	"fmt"
	"github.com/robfig/cron/v3"

	"strings"
)

func reportCron(value string) (string, error) {
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "CRON_TZ=UTC "))
	if len(strings.Fields(value)) != 5 {
		return "", fmt.Errorf("report schedule must have five cron fields and uses UTC")
	}
	value = "CRON_TZ=UTC " + value
	_, err := cron.ParseStandard(value)
	return value, err
}
