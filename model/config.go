package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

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
	DisableDocker               bool            `koanf:"disable_docker" json:"disable_docker"`                   // 关闭 Docker 采集和控制
	DisableDockerControl        bool            `koanf:"disable_docker_control" json:"disable_docker_control"`   // 保留 Docker 采集，关闭控制及配置读取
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
	needsSave := false
	if info, err := os.Stat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("config must be a regular file")
		}
		// An older installation can have a readable secret even without a reload.
		// Do not prevent startup on a read-only volume that cannot be tightened.
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			if err := os.Chmod(path, info.Mode().Perm()&0600); err != nil {
				fmt.Fprintln(os.Stderr, "warning: config permissions could not be restricted")
			}
		}
		if err = c.k.Load(file.Provider(path), new(kubeyaml)); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		needsSave = true
	} else {
		return err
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
			needsSave = true
		} else {
			return fmt.Errorf("generate UUID failed: %v", err)
		}
	}

	if err := ValidateConfig(c, false); err != nil {
		return err
	}
	if needsSave {
		return c.Save()
	}
	return nil
}

// A YAML encoder can emit scalars that decode to a different type. Verify the
// persisted form before acknowledging an edit or replacing a working config.
func (c *AgentConfig) encodeConfig() ([]byte, error) {
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, err
	}
	var restored AgentConfig
	if err := yaml.Unmarshal(data, &restored); err != nil {
		return nil, errors.New("configuration cannot be reloaded from YAML")
	}
	before, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	after, err := json.Marshal(&restored)
	if err != nil || !bytes.Equal(before, after) {
		return nil, errors.New("configuration loses values in YAML")
	}
	return data, nil
}

func (c *AgentConfig) Save() error {
	data, err := c.encodeConfig()
	if err != nil {
		return err
	}
	path := c.filePath
	if path == "" {
		return errors.New("missing config path")
	}
	// Preserve a deliberately linked config instead of replacing the link.
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}

	// Never truncate the current configuration. A failed write or flush must
	// leave the previous credentials usable, including through existing FDs.
	file, err := os.CreateTemp(dir, ".nezha-config-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() {
		if name != "" {
			_ = os.Remove(name)
		}
	}()
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	name = ""
	if runtime.GOOS != "windows" {
		if parent, err := os.Open(dir); err == nil {
			_ = parent.Sync()
			_ = parent.Close()
		}
	}
	return nil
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

	if c.Server == "" {
		return errors.New("server address should not be empty")
	}

	if c.ClientSecret == "" {
		return errors.New("client_secret must be specified")
	}

	if _, err := uuid.ParseUUID(c.UUID); err != nil {
		return err
	}
	if isRemoteEdit {
		server := c.Server
		if target, err := url.Parse(server); err == nil && strings.Contains(server, "://") {
			switch target.Scheme {
			case "dns", "passthrough":
				server = strings.TrimPrefix(target.Path, "/")
			case "unix", "unix-abstract":
				if target.Path != "" {
					server = ""
				}
			default:
				return errors.New("unsupported dashboard resolver")
			}
		}
		if server != "" && !validEndpoint(server) || server == "" && !strings.HasPrefix(c.Server, "unix") {
			return errors.New("dashboard requires host and port")
		}
		for _, endpoint := range c.DNS {
			if !validEndpoint(endpoint) {
				return errors.New("DNS requires host and port")
			}
		}
		_, err := c.encodeConfig()
		return err
	}
	return nil
}

// ConnectionSurvivesRestart replays precisely the same environment precedence
// as Read, but never logs either version of a credential.
func (c AgentConfig) ConnectionSurvivesRestart() bool {
	config := koanf.New("")
	if err := config.Load(env.Provider("NZ_", "", func(key string) string { return strings.ToLower(strings.TrimPrefix(key, "NZ_")) }), nil); err != nil {
		return false
	}
	restored := c.Clone()
	if err := config.Unmarshal("", &restored); err != nil {
		return false
	}
	return c.Server == restored.Server && c.UUID == restored.UUID && c.ClientSecret == restored.ClientSecret && c.TLS == restored.TLS && c.InsecureTLS == restored.InsecureTLS
}

func validEndpoint(address string) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, " /\t\r\n") {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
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
