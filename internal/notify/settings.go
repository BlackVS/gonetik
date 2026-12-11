package notify

type Settings struct {
	WebhookURL     string `koanf:"webhook_url"`
	BackupAlerts   bool   `koanf:"backup_alerts"`
	BackupOverdue  bool   `koanf:"backup_overdue"`
	SecurityAlerts bool   `koanf:"security_alerts"`
	Telegram       struct {
		Enabled  bool   `koanf:"enabled"`
		BotToken string `koanf:"bot_token"`
		ChatID   string `koanf:"chat_id"`
	} `koanf:"telegram"`
	Email struct {
		Enabled       bool     `koanf:"enabled"`
		Address       string   `koanf:"address"`
		Mode          SMTPMode `koanf:"mode"`
		Username      string   `koanf:"username"`
		Password      string   `koanf:"password"`
		From          string   `koanf:"from"`
		To            string   `koanf:"to"`
		HelloName     string   `koanf:"hello_name"`
		TLSServerName string   `koanf:"tls_server_name"`
		TrustedCAPEM  string   `koanf:"trusted_ca_pem"`
		SkipTLSVerify bool     `koanf:"skip_tls_verify"`
	} `koanf:"email"`
}
