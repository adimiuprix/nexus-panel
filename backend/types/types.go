package types

// Port of src/types/nexus.ts — JSON shapes must match the Node/Express API exactly.

type UserRole = string // 'Super Administrator' | 'Administrator' | 'Operator' | 'Read Only'

type UserAccount struct {
	ID                uint    `json:"id"`
	Name              string  `json:"name"`
	Email             string  `json:"email"`
	Role              string  `json:"role"`
	Status            string  `json:"status"`
	TwoFactorEnabled  bool    `json:"twoFactorEnabled"`
	LastLoginAt       string  `json:"lastLoginAt"`
	AvatarURL         *string `json:"avatarUrl,omitempty"`
}

type DiskPartition struct {
	MountPoint  string  `json:"mountPoint"`
	Filesystem  string  `json:"filesystem"`
	UsedGB      float64 `json:"usedGb"`
	TotalGB     float64 `json:"totalGb"`
	IOReadMbps  float64 `json:"ioReadMbps"`
	IOWriteMbps float64 `json:"ioWriteMbps"`
}

type NetworkInterface struct {
	Name          string  `json:"name"`
	IPv4          string  `json:"ipv4"`
	RxMbps        float64 `json:"rxMbps"`
	TxMbps        float64 `json:"txMbps"`
	PacketsPerSec int     `json:"packetsPerSec"`
}

type ServerNode struct {
	ID                 string             `json:"id"`
	Name               string             `json:"name"`
	Hostname           string             `json:"hostname"`
	IPAddress          string             `json:"ipAddress"`
	PublicIP           string             `json:"publicIp"`
	OS                 string             `json:"os"`
	KernelVersion      string             `json:"kernelVersion"`
	Architecture       string             `json:"architecture"`
	CPUModel           string             `json:"cpuModel"`
	CPUCores           int                 `json:"cpuCores"`
	RAMTotalGB         float64            `json:"ramTotalGb"`
	RAMUsedGB          float64            `json:"ramUsedGb"`
	SwapTotalGB        float64            `json:"swapTotalGb"`
	SwapUsedGB         float64            `json:"swapUsedGb"`
	DiskTotalGB        float64            `json:"diskTotalGb"`
	DiskUsedGB         float64            `json:"diskUsedGb"`
	CPUUsage           float64            `json:"cpuUsage"`
	LoadAverage        [3]float64         `json:"loadAverage"`
	NetworkInMbps      float64            `json:"networkInMbps"`
	NetworkOutMbps     float64            `json:"networkOutMbps"`
	UptimeSeconds      int64              `json:"uptimeSeconds"`
	ProcessCount       int                `json:"processCount"`
	TemperatureCelsius *float64           `json:"temperatureCelsius,omitempty"`
	Status             string             `json:"status"`
	AgentStatus        string             `json:"agentStatus"`
	AgentVersion       string             `json:"agentVersion"`
	EnrollmentToken    *string            `json:"enrollmentToken,omitempty"`
	Group              string             `json:"group"`
	Tags               []string           `json:"tags"`
	Region             string             `json:"region"`
	LastSeenAt         string             `json:"lastSeenAt"`
	IsLiveHost         bool               `json:"isLiveHost"`
	Partitions         []DiskPartition    `json:"partitions"`
	Interfaces         []NetworkInterface `json:"interfaces"`
}

type MetricSample struct {
	Timestamp string  `json:"timestamp"`
	Label     string  `json:"label"`
	CPU       float64 `json:"cpu"`
	RAM       float64 `json:"ram"`
	DiskIO    float64 `json:"diskIo"`
	NetIn     float64 `json:"netIn"`
	NetOut    float64 `json:"netOut"`
	Load      float64 `json:"load"`
}

type WebsiteRedirect struct {
	ID         string `json:"id"`
	SourcePath string `json:"sourcePath"`
	TargetURL  string `json:"targetUrl"`
	StatusCode int    `json:"statusCode"`
}

type FtpAccount struct {
	Username string `json:"username"`
	Path     string `json:"path"`
}

type Website struct {
	ID              string             `json:"id"`
	ServerID        string             `json:"serverId"`
	Domain          string             `json:"domain"`
	Aliases         []string           `json:"aliases"`
	Ports           []int              `json:"ports"`
	DocumentRoot    string             `json:"documentRoot"`
	Description     *string            `json:"description,omitempty"`
	WebServer       string             `json:"webServer"`
	Language        string             `json:"language"`
	RuntimeVersion  string             `json:"runtimeVersion,omitempty"`
	AppPort         *int               `json:"appPort"`
	StartCommand    *string            `json:"startCommand"`
	PhpVersion      string             `json:"phpVersion"`
	SitePreset      *string            `json:"sitePreset,omitempty"`
	ProxyTarget     *string            `json:"proxyTarget,omitempty"`
	SSLEnabled      bool               `json:"sslEnabled"`
	SSLExpiryDays   *int               `json:"sslExpiryDays"`
	FTPAccount      *FtpAccount        `json:"ftpAccount"`
	DatabaseName    *string            `json:"databaseName"`
	Status          string             `json:"status"`
	RequestsPerMin  int                 `json:"requestsPerMin"`
	BandwidthMbToday float64           `json:"bandwidthMbToday"`
	VhostConfig     string             `json:"vhostConfig"`
	Redirects       []WebsiteRedirect  `json:"redirects"`
	AccessLogs      []string           `json:"accessLogs"`
	ErrorLogs       []string           `json:"errorLogs"`
	CreatedAt       string             `json:"createdAt"`
}

type PhpExtension struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Category    string `json:"category,omitempty"`
}

type PhpVersionEntry struct {
	Version           string          `json:"version"`
	Installed         bool            `json:"installed"`
	IsDefault         bool            `json:"isDefault"`
	FpmStatus         string          `json:"fpmStatus"`
	MemoryLimit       string          `json:"memoryLimit"`
	MaxExecutionTime  int             `json:"maxExecutionTime"`
	UploadMaxFilesize string          `json:"uploadMaxFilesize"`
	PmMode             string          `json:"pmMode"`
	PmMaxChildren      int             `json:"pmMaxChildren"`
	Extensions         []PhpExtension  `json:"extensions"`
	PhpIniSnippet      string          `json:"phpIniSnippet"`
}

type RuntimeProcess struct {
	ID           string  `json:"id"`
	ServerID     string  `json:"serverId"`
	Name         string  `json:"name"`
	Runtime      string  `json:"runtime"`
	Version      string  `json:"version"`
	Port         int     `json:"port"`
	Pid          int     `json:"pid"`
	MemoryMB     float64 `json:"memoryMb"`
	CpuPercent   float64 `json:"cpuPercent"`
	Status       string  `json:"status"`
	EntryCommand string  `json:"entryCommand"`
}

type DatabaseInstance struct {
	ID           string   `json:"id"`
	ServerID     string   `json:"serverId"`
	Name         string   `json:"name"`
	Engine       string   `json:"engine"`
	Version      string   `json:"version"`
	SizeMB       float64 `json:"sizeMb"`
	TablesCount  int      `json:"tablesCount"`
	Charset      string   `json:"charset"`
	Port         int      `json:"port"`
	Host         string   `json:"host"`
	Status       string   `json:"status"`
	LastBackupAt *string  `json:"lastBackupAt"`
}

type DatabaseUser struct {
	ID         string   `json:"id"`
	ServerID   string   `json:"serverId"`
	Username   string   `json:"username"`
	Engine     string   `json:"engine"`
	HostScope  string   `json:"hostScope"`
	Privileges []string `json:"privileges"`
	Databases  []string `json:"databases"`
}

type FileEntry struct {
	Name        string  `json:"name"`
	Path        string  `json:"path"`
	Type        string  `json:"type"`
	SizeBytes   int64   `json:"sizeBytes"`
	Permissions string  `json:"permissions"`
	Owner       string  `json:"owner"`
	ModifiedAt  string  `json:"modifiedAt"`
	Content     *string `json:"content,omitempty"`
	OriginalDir *string `json:"originalDir,omitempty"`
}

type FirewallRule struct {
	ID        string `json:"id"`
	ServerID  string `json:"serverId"`
	Port      string `json:"port"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	SourceIP  string `json:"sourceIp"`
	Comment   string `json:"comment"`
	Protected bool   `json:"protected"`
}

type Fail2banJail struct {
	ID               string   `json:"id"`
	ServerID         string   `json:"serverId"`
	Jail             string   `json:"jail"`
	Status           string   `json:"status"`
	FailedAttempts24h int     `json:"failedAttempts24h"`
	BannedIps        []string `json:"bannedIps"`
	MaxRetry         int      `json:"maxRetry"`
	BanTimeMinutes   int      `json:"banTimeMinutes"`
}

type SslCertificate struct {
	ID            string `json:"id"`
	ServerID      string `json:"serverId"`
	Domain        string `json:"domain"`
	Issuer        string `json:"issuer"`
	ValidFrom     string `json:"validFrom"`
	ValidUntil    string `json:"validUntil"`
	DaysRemaining int    `json:"daysRemaining"`
	AutoRenew     bool   `json:"autoRenew"`
	Status        string `json:"status"`
	KeyType       string `json:"keyType"`
}

type EnvVar struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Masked bool   `json:"masked"`
}

type DeploymentRecord struct {
	ID            string    `json:"id"`
	ServerID      string    `json:"serverId"`
	WebsiteID     string    `json:"websiteId"`
	AppName       string    `json:"appName"`
	Framework     string    `json:"framework"`
	Repository    string    `json:"repository"`
	Branch        string    `json:"branch"`
	CommitHash    string    `json:"commitHash"`
	BuildCommand  string    `json:"buildCommand"`
	DeployCommand string    `json:"deployCommand"`
	EnvVars       []EnvVar  `json:"envVars"`
	Status        string    `json:"status"`
	DurationSec   int       `json:"durationSec"`
	DeployedAt    string    `json:"deployedAt"`
	LogLines      []string  `json:"logLines"`
}

type SystemService struct {
	Name          string   `json:"name"`
	ServerID      string   `json:"serverId"`
	DisplayName   string   `json:"displayName"`
	Category      string   `json:"category"`
	Status        string   `json:"status"`
	EnabledOnBoot bool     `json:"enabledOnBoot"`
	MemoryMB      float64  `json:"memoryMb"`
	CpuPercent    float64  `json:"cpuPercent"`
	Uptime        string   `json:"uptime"`
	RecentLogs    []string `json:"recentLogs"`
}

type CronJob struct {
	ID           string `json:"id"`
	ServerID     string `json:"serverId"`
	Name         string `json:"name"`
	Expression   string `json:"expression"`
	HumanSchedule string `json:"humanSchedule"`
	Command      string `json:"command"`
	User         string `json:"user"`
	Enabled      bool   `json:"enabled"`
	LastRunAt    string `json:"lastRunAt"`
	LastExitCode int    `json:"lastExitCode"`
	NextRunAt    string `json:"nextRunAt"`
}

type BackupArchive struct {
	ID               string  `json:"id"`
	ServerID         string  `json:"serverId"`
	Name             string  `json:"name"`
	BackupType       string  `json:"backupType"`
	StorageLocation  string  `json:"storageLocation"`
	SizeGb           float64 `json:"sizeGb"`
	Encrypted        bool    `json:"encrypted"`
	ChecksumVerified bool    `json:"checksumVerified"`
	Status           string  `json:"status"`
	CreatedAt        string  `json:"createdAt"`
}

type AlertRuleThresholds struct {
	CpuPercent      int  `json:"cpuPercent"`
	RamPercent      int  `json:"ramPercent"`
	DiskPercent     int  `json:"diskPercent"`
	SSLExpiryDays   int  `json:"sslExpiryDays"`
	EmailEnabled    bool `json:"emailEnabled"`
	TelegramEnabled bool `json:"telegramEnabled"`
	InAppEnabled    bool `json:"inAppEnabled"`
}

type AlertEvent struct {
	ID           string `json:"id"`
	ServerID     string `json:"serverId"`
	ServerName   string `json:"serverName"`
	Severity     string `json:"severity"`
	Category     string `json:"category"`
	Title        string `json:"title"`
	Detail       string `json:"detail"`
	Acknowledged bool   `json:"acknowledged"`
	CreatedAt    string `json:"createdAt"`
}

type ApiToken struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix"`
	Role       string `json:"role"`
	LastUsedAt string `json:"lastUsedAt"`
	ExpiresAt  string `json:"expiresAt"`
}

type AuditLogEntry struct {
	ID         string `json:"id"`
	UserID     string `json:"userId"`
	UserEmail  string `json:"userEmail"`
	ServerID   string `json:"serverId"`
	ServerName string `json:"serverName"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	Details    string `json:"details"`
	Severity   string `json:"severity"`
	IPAddress  string `json:"ipAddress"`
	CreatedAt  string `json:"createdAt"`
}

type AppStatePayload struct {
	CurrentUser    *UserAccount           `json:"currentUser"`
	Servers        []ServerNode           `json:"servers"`
	Websites       []Website              `json:"websites"`
	PhpVersions    []PhpVersionEntry      `json:"phpVersions"`
	RuntimeProcesses []RuntimeProcess    `json:"runtimeProcesses"`
	Databases      []DatabaseInstance     `json:"databases"`
	DatabaseUsers  []DatabaseUser         `json:"databaseUsers"`
	FirewallRules  []FirewallRule        `json:"firewallRules"`
	FirewallEnabled map[string]bool       `json:"firewallEnabled"`
	Fail2banJails  []Fail2banJail        `json:"fail2banJails"`
	SslCertificates []SslCertificate     `json:"sslCertificates"`
	Deployments    []DeploymentRecord     `json:"deployments"`
	Services       []SystemService       `json:"services"`
	CronJobs       []CronJob             `json:"cronJobs"`
	Backups        []BackupArchive       `json:"backups"`
	Alerts         []AlertEvent          `json:"alerts"`
	AlertThresholds AlertRuleThresholds  `json:"alertThresholds"`
	Users          []UserAccount         `json:"users"`
	ApiTokens      []ApiToken            `json:"apiTokens"`
	AuditLogs      []AuditLogEntry       `json:"auditLogs"`
}

func InitialThresholds() AlertRuleThresholds {
	return AlertRuleThresholds{
		CpuPercent:      90,
		RamPercent:      90,
		DiskPercent:     85,
		SSLExpiryDays:   14,
		EmailEnabled:    true,
		TelegramEnabled: true,
		InAppEnabled:    true,
	}
}

type AuthStatusPayload struct {
	SetupRequired         bool   `json:"setupRequired"`
	EnvPasscodeConfigured bool   `json:"envPasscodeConfigured"`
	DefaultEmail          string `json:"defaultEmail"`
}
