package model

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/go-uuid"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"sigs.k8s.io/yaml"
)

//go:generate go run gen/gen.go -type=AgentConfig
type AgentConfig struct {
	Debug bool `koanf:"debug" json:"debug"`

	Server       string `koanf:"server" json:"server"`               // 服务器地址
	ClientSecret string `koanf:"client_secret" json:"client_secret"` // 客户端密钥
	UUID         string `koanf:"uuid" json:"uuid"`

	HardDrivePartitionAllowlist []string        `koanf:"hard_drive_partition_allowlist" json:"hard_drive_partition_allowlist,omitempty"`
	NICAllowlist                map[string]bool `koanf:"nic_allowlist" json:"nic_allowlist,omitempty"`
	DNS                         []string        `koanf:"dns" json:"dns,omitempty"`
	GPU                         bool            `koanf:"gpu" json:"gpu"`                                         // 是否检查GPU
	Temperature                 bool            `koanf:"temperature" json:"temperature"`                         // 是否检查温度
	SkipConnectionCount         bool            `koanf:"skip_connection_count" json:"skip_connection_count"`     // 跳过连接数检查
	SkipProcsCount              bool            `koanf:"skip_procs_count" json:"skip_procs_count"`               // 跳过进程数量检查
	DisableAutoUpdate           bool            `koanf:"disable_auto_update" json:"disable_auto_update"`         // 关闭自动更新
	DisableForceUpdate          bool            `koanf:"disable_force_update" json:"disable_force_update"`       // 关闭强制更新
	DisableCommandExecute       bool            `koanf:"disable_command_execute" json:"disable_command_execute"` // 关闭命令执行
	ReportDelay                 uint32          `koanf:"report_delay" json:"report_delay"`                       // 报告间隔
	TLS                         bool            `koanf:"tls" json:"tls"`                                         // 是否使用TLS加密传输至服务端
	InsecureTLS                 bool            `koanf:"insecure_tls" json:"insecure_tls"`                       // 是否禁用证书检查
	UseIPv6CountryCode          bool            `koanf:"use_ipv6_country_code" json:"use_ipv6_country_code"`     // 默认优先展示IPv6旗帜
	UseGiteeToUpgrade           bool            `koanf:"use_gitee_to_upgrade" json:"use_gitee_to_upgrade"`       // 已弃用：Gitee 镜像已下线，保留以兼容旧配置，等同于 use_atomgit_to_upgrade
	UseAtomGitToUpgrade         bool            `koanf:"use_atomgit_to_upgrade" json:"use_atomgit_to_upgrade"`   // 强制从AtomGit获取更新
	DisableNat                  bool            `koanf:"disable_nat" json:"disable_nat"`                         // 关闭内网穿透
	DisableSendQuery            bool            `koanf:"disable_send_query" json:"disable_send_query"`           // 关闭发送TCP/ICMP/HTTP请求
	IPReportPeriod              uint32          `koanf:"ip_report_period" json:"ip_report_period"`               // IP上报周期
	SelfUpdatePeriod            uint32          `koanf:"self_update_period" json:"self_update_period"`           // 自动更新周期
	CustomIPApi                 []string        `koanf:"custom_ip_api" json:"custom_ip_api,omitempty"`           // 自定义 IP API                      // 重载间隔

	k        *koanf.Koanf `json:"-"`
	filePath string       `json:"-"`
}

func (c AgentConfig) Clone() AgentConfig {
	cloned := c
	cloned.HardDrivePartitionAllowlist = slices.Clone(c.HardDrivePartitionAllowlist)
	cloned.NICAllowlist = maps.Clone(c.NICAllowlist)
	cloned.DNS = slices.Clone(c.DNS)
	cloned.CustomIPApi = slices.Clone(c.CustomIPApi)
	return cloned
}

// Read 从给定的文件目录加载配置文件
func (c *AgentConfig) Read(path string) error {
	c.k = koanf.New("")
	c.filePath = path
	saveOnce := sync.OnceValue(c.Save)

	if _, err := os.Stat(path); err == nil {
		err = c.k.Load(file.Provider(path), new(kubeyaml))
		if err != nil {
			return err
		}
	} else {
		defer saveOnce()
	}

	err := c.k.Load(env.Provider("NZ_", "", func(s string) string {
		return strings.ToLower(strings.TrimPrefix(s, "NZ_"))
	}), nil)
	if err != nil {
		return err
	}

	err = c.k.Unmarshal("", c)
	if err != nil {
		return err
	}

	if c.UUID == "" {
		if uuid, err := uuid.GenerateUUID(); err == nil {
			c.UUID = uuid
			defer saveOnce()
		} else {
			return fmt.Errorf("generate UUID failed: %v", err)
		}
	}

	return ValidateConfig(c, false)
}

func (c *AgentConfig) Save() error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}

	dir := filepath.Dir(c.filePath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}

	if err := os.WriteFile(c.filePath, data, 0600); err != nil {
		return err
	}
	// os.WriteFile only applies the perm argument on CREATE; an existing
	// 0644 file keeps its permissions even though we asked for 0600.
	// Explicit Chmod tightens it so the new client_secret never sits in a
	// world-readable file (a same-host attacker could otherwise read it
	// and impersonate the agent against the dashboard).
	return os.Chmod(c.filePath, 0600)
}

func ValidateConfig(c *AgentConfig, isRemoteEdit bool) error {
	if c.ReportDelay == 0 {
		c.ReportDelay = 3
	}

	if c.IPReportPeriod == 0 {
		c.IPReportPeriod = 1800
	} else if c.IPReportPeriod < 30 {
		c.IPReportPeriod = 30
	}

	if c.ReportDelay < 1 || c.ReportDelay > 4 {
		return errors.New("report-delay ranges from 1-4")
	}

	for _, apiURL := range c.CustomIPApi {
		parsed, err := url.Parse(apiURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("custom_ip_api entry %q must use http or https scheme", apiURL)
		}
	}

	// 远程下发的配置同样要检查连接三要素。调用方是把下发内容叠加在当前配置上再来校验的，
	// 没带的字段保持原值，所以这里只会拦下“显式把它们改成空或非法值”的推送——
	// 这种配置一旦落盘，agent 就再也连不回面板，也没法再远程改回来。
	// isRemoteEdit 目前不再影响校验，参数保留是为了不改调用方。
	_ = isRemoteEdit
	if c.Server == "" {
		return errors.New("server address should not be empty")
	}

	if c.ClientSecret == "" {
		return errors.New("client_secret must be specified")
	}

	if _, err := uuid.ParseUUID(c.UUID); err != nil {
		return err
	}

	return nil
}

type kubeyaml struct{}

// Unmarshal parses the given YAML bytes.
func (k *kubeyaml) Unmarshal(b []byte) (map[string]interface{}, error) {
	var out map[string]interface{}
	if err := yaml.Unmarshal(b, &out); err != nil {
		return nil, err
	}

	return out, nil
}

// Marshal marshals the given config map to YAML bytes.
func (k *kubeyaml) Marshal(o map[string]interface{}) ([]byte, error) {
	return yaml.Marshal(o)
}
