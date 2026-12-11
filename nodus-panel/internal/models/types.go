package models

type UserAccount struct {
	ID               int64   `json:"id"`
	Name             string  `json:"name"`
	Email            string  `json:"email"`
	Role             string  `json:"role"`
	Status           string  `json:"status"`
	TwoFactorEnabled bool    `json:"twoFactorEnabled"`
	LastLoginAt      string  `json:"lastLoginAt"`
	AvatarURL        *string `json:"avatarUrl,omitempty"`
}

type AuthStatusPayload struct {
	SetupRequired         bool   `json:"setupRequired"`
	EnvPasscodeConfigured bool   `json:"envPasscodeConfigured"`
	DefaultEmail          string `json:"defaultEmail"`
	HasRefreshSession     bool   `json:"hasRefreshSession"`
}

type DiskPartition struct {
	MountPoint  string  `json:"mountPoint"`
	Filesystem  string  `json:"filesystem"`
	UsedGB      float64 `json:"usedGb"`
	TotalGB     float64 `json:"totalGb"`
	IOReadMBps  float64 `json:"ioReadMbps"`
	IOWriteMBps float64 `json:"ioWriteMbps"`
}

type NetworkInterface struct {
	Name          string  `json:"name"`
	IPv4          string  `json:"ipv4"`
	RxMbps        float64 `json:"rxMbps"`
	TxMbps        float64 `json:"txMbps"`
	PacketsPerSec int     `json:"packetsPerSec"`
}

type VpsHost struct {
	Hostname           string             `json:"hostname"`
	IPAddress          string             `json:"ipAddress"`
	PublicIP           string             `json:"publicIp"`
	OS                 string             `json:"os"`
	KernelVersion      string             `json:"kernelVersion"`
	Architecture       string             `json:"architecture"`
	CPUModel           string             `json:"cpuModel"`
	CPUCores           int                `json:"cpuCores"`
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

type WebsiteFtpAccount struct {
	Username string `json:"username"`
	Path     string `json:"path"`
}

type Website struct {
	ID               string             `json:"id"`
	Domain           string             `json:"domain"`
	Aliases          []string           `json:"aliases"`
	Ports            []int              `json:"ports"`
	DocumentRoot     string             `json:"documentRoot"`
	Description      string             `json:"description,omitempty"`
	WebServer        string             `json:"webServer"`
	Language         string             `json:"language"`
	RuntimeVersion   string             `json:"runtimeVersion,omitempty"`
	AppPort          *int               `json:"appPort"`
	StartCommand     *string            `json:"startCommand"`
	PhpVersion       string             `json:"phpVersion"`
	SitePreset       string             `json:"sitePreset,omitempty"`
	ProxyTarget      string             `json:"proxyTarget,omitempty"`
	SslEnabled       bool               `json:"sslEnabled"`
	SslExpiryDays    *int               `json:"sslExpiryDays"`
	FtpAccount       *WebsiteFtpAccount `json:"ftpAccount"`
	DatabaseName     *string            `json:"databaseName"`
	Status           string             `json:"status"`
	RequestsPerMin   int                `json:"requestsPerMin"`
	BandwidthMbToday float64            `json:"bandwidthMbToday"`
	VhostConfig      string             `json:"vhostConfig"`
	Redirects        []WebsiteRedirect  `json:"redirects"`
	AccessLogs       []string           `json:"accessLogs"`
	ErrorLogs        []string           `json:"errorLogs"`
	CreatedAt        string             `json:"createdAt"`
}

type PhpExtension struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Category    string `json:"category,omitempty"`
}

type PhpVersionEntry struct {
	Version           string         `json:"version"`
	Installed         bool           `json:"installed"`
	IsDefault         bool           `json:"isDefault"`
	FpmStatus         string         `json:"fpmStatus"`
	MemoryLimit       string         `json:"memoryLimit"`
	MaxExecutionTime  int            `json:"maxExecutionTime"`
	UploadMaxFilesize string         `json:"uploadMaxFilesize"`
	PmMode            string         `json:"pmMode"`
	PmMaxChildren     int            `json:"pmMaxChildren"`
	Extensions        []PhpExtension `json:"extensions"`
	PhpIniSnippet     string         `json:"phpIniSnippet"`
}

type RuntimeProcess struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Runtime      string  `json:"runtime"`
	Version      string  `json:"version"`
	Port         int     `json:"port"`
	PID          int     `json:"pid"`
	MemoryMB     float64 `json:"memoryMb"`
	CPUPercent   float64 `json:"cpuPercent"`
	Status       string  `json:"status"`
	EntryCommand string  `json:"entryCommand"`
}

type DatabaseInstance struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	Engine       string  `json:"engine"`
	Version      string  `json:"version"`
	SizeMB       float64 `json:"sizeMb"`
	TablesCount  int     `json:"tablesCount"`
	Charset      string  `json:"charset"`
	Port         int     `json:"port"`
	Host         string  `json:"host"`
	Status       string  `json:"status"`
	LastBackupAt *string `json:"lastBackupAt"`
}

type DatabaseUser struct {
	ID         string   `json:"id"`
	Username   string   `json:"username"`
	Engine     string   `json:"engine"`
	HostScope  string   `json:"hostScope"`
	Privileges []string `json:"privileges"`
	Databases  []string `json:"databases"`
}

type FileEntry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Type        string `json:"type"`
	SizeBytes   int64  `json:"sizeBytes"`
	Permissions string `json:"permissions"`
	Owner       string `json:"owner"`
	ModifiedAt  string `json:"modifiedAt"`
	Content     string `json:"content,omitempty"`
	OriginalDir string `json:"originalDir,omitempty"`
}

type FirewallRule struct {
	ID        string `json:"id"`
	Port      string `json:"port"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	SourceIP  string `json:"sourceIp"`
	Comment   string `json:"comment"`
	Protected bool   `json:"protected,omitempty"`
}

type Fail2banJail struct {
	ID                string   `json:"id"`
	Jail              string   `json:"jail"`
	Status            string   `json:"status"`
	FailedAttempts24h int      `json:"failedAttempts24h"`
	BannedIPs         []string `json:"bannedIps"`
	MaxRetry          int      `json:"maxRetry"`
	BanTimeMinutes    int      `json:"banTimeMinutes"`
}

type SslCertificate struct {
	ID            string `json:"id"`
	Domain        string `json:"domain"`
	Issuer        string `json:"issuer"`
	ValidFrom     string `json:"validFrom"`
	ValidUntil    string `json:"validUntil"`
	DaysRemaining int    `json:"daysRemaining"`
	AutoRenew     bool   `json:"autoRenew"`
	Status        string `json:"status"`
	KeyType       string `json:"keyType"`
}

type DeploymentEnvVar struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Masked bool   `json:"masked"`
}

type DeploymentCommit struct {
	Hash         string `json:"hash"`
	ShortHash    string `json:"shortHash"`
	Message      string `json:"message"`
	Author       string `json:"author"`
	RelativeDate string `json:"relativeDate"`
}

type DeploymentRecord struct {
	ID                 string             `json:"id"`
	WebsiteID          string             `json:"websiteId"`
	AppName            string             `json:"appName"`
	Framework          string             `json:"framework"`
	Repository         string             `json:"repository"`
	Branch             string             `json:"branch"`
	TargetPath         string             `json:"targetPath"`
	CommitHash         string             `json:"commitHash"`
	PreviousCommitHash string             `json:"previousCommitHash,omitempty"`
	CommitMessage      string             `json:"commitMessage,omitempty"`
	BuildCommand       string             `json:"buildCommand"`
	DeployCommand      string             `json:"deployCommand"`
	EnvVars            []DeploymentEnvVar `json:"envVars"`
	Status             string             `json:"status"`
	DurationSec        int                `json:"durationSec"`
	DeployedAt         string             `json:"deployedAt"`
	LogLines           []string           `json:"logLines"`
}

type SystemService struct {
	Name             string   `json:"name"`
	DisplayName      string   `json:"displayName"`
	Category         string   `json:"category"`
	Status           string   `json:"status"`
	EnabledOnBoot    bool     `json:"enabledOnBoot"`
	MemoryMB         float64  `json:"memoryMb"`
	CPUPercent       float64  `json:"cpuPercent"`
	Uptime           string   `json:"uptime"`
	RecentLogs       []string `json:"recentLogs"`
	Description      string   `json:"description,omitempty"`
	ExecStart        string   `json:"execStart,omitempty"`
	WorkingDirectory string   `json:"workingDirectory,omitempty"`
	RunAsUser        string   `json:"runAsUser,omitempty"`
	PID              *int     `json:"pid,omitempty"`
	Custom           bool     `json:"custom,omitempty"`
	InitSystem       string   `json:"initSystem,omitempty"`
}

type CreateServicePayload struct {
	Name             string `json:"name"`
	DisplayName      string `json:"displayName"`
	Description      string `json:"description"`
	ExecStart        string `json:"execStart"`
	WorkingDirectory string `json:"workingDirectory"`
	RunAsUser        string `json:"runAsUser"`
	Category         string `json:"category"`
	AutoStart        bool   `json:"autoStart"`
	EnabledOnBoot    bool   `json:"enabledOnBoot"`
}

type CronJob struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Expression    string `json:"expression"`
	HumanSchedule string `json:"humanSchedule"`
	Command       string `json:"command"`
	User          string `json:"user"`
	Enabled       bool   `json:"enabled"`
	LastRunAt     string `json:"lastRunAt"`
	LastExitCode  int    `json:"lastExitCode"`
	NextRunAt     string `json:"nextRunAt"`
	Source        string `json:"source,omitempty"`
	ReadOnly      bool   `json:"readOnly,omitempty"`
	Custom        bool   `json:"custom,omitempty"`
}

type BackupArchive struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	BackupType       string  `json:"backupType"`
	StorageLocation  string  `json:"storageLocation"`
	SizeGB           float64 `json:"sizeGb"`
	Encrypted        bool    `json:"encrypted"`
	ChecksumVerified bool    `json:"checksumVerified"`
	Status           string  `json:"status"`
	CreatedAt        string  `json:"createdAt"`
}

type AlertRuleThresholds struct {
	CPUPercent      int  `json:"cpuPercent"`
	RAMPercent      int  `json:"ramPercent"`
	DiskPercent     int  `json:"diskPercent"`
	SSLExpiryDays   int  `json:"sslExpiryDays"`
	EmailEnabled    bool `json:"emailEnabled"`
	TelegramEnabled bool `json:"telegramEnabled"`
	InAppEnabled    bool `json:"inAppEnabled"`
}

func InitialThresholds() AlertRuleThresholds {
	return AlertRuleThresholds{
		CPUPercent:      90,
		RAMPercent:      90,
		DiskPercent:     85,
		SSLExpiryDays:   14,
		EmailEnabled:    true,
		TelegramEnabled: true,
		InAppEnabled:    true,
	}
}

type AlertEvent struct {
	ID           string `json:"id"`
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
	ServerName string `json:"serverName"`
	Action     string `json:"action"`
	Resource   string `json:"resource"`
	Details    string `json:"details"`
	Severity   string `json:"severity"`
	IPAddress  string `json:"ipAddress"`
	CreatedAt  string `json:"createdAt"`
}

type AppStatePayload struct {
	CurrentUser           *UserAccount        `json:"currentUser"`
	Host                  VpsHost             `json:"host"`
	Websites              []Website           `json:"websites"`
	PhpVersions           []PhpVersionEntry   `json:"phpVersions"`
	RuntimeProcesses      []RuntimeProcess    `json:"runtimeProcesses"`
	Databases             []DatabaseInstance  `json:"databases"`
	DatabaseUsers         []DatabaseUser      `json:"databaseUsers"`
	FirewallRules         []FirewallRule      `json:"firewallRules"`
	FirewallEnabled       bool                `json:"firewallEnabled"`
	FirewallInstalled     bool                `json:"firewallInstalled"`
	FirewallDefaultPolicy string              `json:"firewallDefaultPolicy"`
	Fail2banJails         []Fail2banJail      `json:"fail2banJails"`
	Fail2banInstalled     bool                `json:"fail2banInstalled"`
	Fail2banRunning       bool                `json:"fail2banRunning"`
	SslCertificates       []SslCertificate    `json:"sslCertificates"`
	Deployments           []DeploymentRecord  `json:"deployments"`
	Services              []SystemService     `json:"services"`
	InitSystem            string              `json:"initSystem"`
	CronJobs              []CronJob           `json:"cronJobs"`
	CronDaemonInstalled   bool                `json:"cronDaemonInstalled"`
	CronDaemonRunning     bool                `json:"cronDaemonRunning"`
	Backups               []BackupArchive     `json:"backups"`
	Alerts                []AlertEvent        `json:"alerts"`
	AlertThresholds       AlertRuleThresholds `json:"alertThresholds"`
	Users                 []UserAccount       `json:"users"`
	ApiTokens             []ApiToken          `json:"apiTokens"`
	AuditLogs             []AuditLogEntry     `json:"auditLogs"`
}

type TerminalSessionSummary struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Shell          string `json:"shell"`
	PID            *int   `json:"pid"`
	Cwd            string `json:"cwd"`
	Cols           int    `json:"cols"`
	Rows           int    `json:"rows"`
	Status         string `json:"status"`
	ExitCode       *int   `json:"exitCode"`
	CreatedAt      string `json:"createdAt"`
	LastActivityAt string `json:"lastActivityAt"`
}

type TerminalSessionStreamEvent struct {
	Type       string  `json:"type"`
	DataBase64 string  `json:"dataBase64,omitempty"`
	Cwd        string  `json:"cwd,omitempty"`
	PID        *int    `json:"pid,omitempty"`
	Status     string  `json:"status,omitempty"`
	Code       *int    `json:"code,omitempty"`
}
