package selfupdate

// Transition is the safe operator-facing part of a frozen state preview.
type Transition struct {
	From               string   `json:"from"`
	To                 string   `json:"to"`
	Digest             string   `json:"digest"`
	SuspendedSchedules []string `json:"suspended_schedules"`
	StorageMonitors    int64    `json:"storage_monitors"`
	PendingStorage     int64    `json:"pending_storage"`
	PendingWebhook     int64    `json:"pending_webhook"`
}
